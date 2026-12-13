#define _POSIX_C_SOURCE 200809L
/* Tes ujung-ke-ujung Tahap 5: seluruh tumpukan client embengdns
 * (TCP lokal -> smux -> Noise -> KCP -> wire DNS) lawan server mini
 * yang memakai blok yang sama dari sisi server (KCP + Noise responder
 * noise-c + smux echo), disambung transport pipa berisi wire DNS asli.
 * UDP sandbox terblokir total, jadi pipa menggantikan soket UDP;
 * format wire DNS-nya tetap yang asli. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <noise/protocol.h>
#include "../src/dnstt_session.h"
#include "../src/dnstt_dns.h"
#include "../src/base32.h"
/* ================= antrean wire ================= */
#define WQ_MAX 512
struct wq { pthread_mutex_t mu; pthread_cond_t cond; uint8_t *data[WQ_MAX]; size_t len[WQ_MAX]; int head, tail, count; };
static void wq_init(struct wq *q) { memset(q, 0, sizeof *q); pthread_mutex_init(&q->mu, NULL); pthread_cond_init(&q->cond, NULL); }
static int wq_push(struct wq *q, const uint8_t *d, size_t n) {
    pthread_mutex_lock(&q->mu);
    if (q->count >= WQ_MAX) { pthread_mutex_unlock(&q->mu); return -1; }
    uint8_t *cp = malloc(n); memcpy(cp, d, n);
    q->data[q->tail] = cp; q->len[q->tail] = n; q->tail = (q->tail + 1) % WQ_MAX; q->count++;
    pthread_cond_signal(&q->cond);
    pthread_mutex_unlock(&q->mu);
    return 0;
}
static int wq_pop(struct wq *q, uint8_t *out, size_t cap, int timeout_ms) {
    pthread_mutex_lock(&q->mu);
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000; ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    while (q->count == 0) {
        if (pthread_cond_timedwait(&q->cond, &q->mu, &ts) != 0) { pthread_mutex_unlock(&q->mu); return 0; }
    }
    size_t n = q->len[q->head]; if (n > cap) n = cap;
    memcpy(out, q->data[q->head], n);
    free(q->data[q->head]);
    q->head = (q->head + 1) % WQ_MAX; q->count--;
    pthread_mutex_unlock(&q->mu);
    return (int)n;
}
/* ================= transport client ================= */
struct pipe_tp { struct wq *out, *in; };
static int tp_send(void *ctx, const uint8_t *w, size_t n) { struct pipe_tp *p = ctx; return wq_push(p->out, w, n); }
static int tp_recv(void *ctx, uint8_t *w, size_t cap, int tmo) { struct pipe_tp *p = ctx; return wq_pop(p->in, w, cap, tmo); }
/* ================= server mini ================= */
static const char *DOMAIN = "t.example.com";
static uint8_t SERVER_PRIV[32], SERVER_PUB[32];
struct server {
    struct wq *in, *out;             /* query masuk, response keluar */
    dnstt_kcp_stream *ks;
    pthread_mutex_t pend_mu;
    uint8_t pend[256][512]; size_t pend_len[256]; int pend_count;
    int started;
};
static int srv_kcp_output(const uint8_t *pkt, size_t len, void *user) {
    struct server *sv = user;
    pthread_mutex_lock(&sv->pend_mu);
    if (sv->pend_count < 256 && len <= 512) { memcpy(sv->pend[sv->pend_count], pkt, len); sv->pend_len[sv->pend_count] = len; sv->pend_count++; }
    pthread_mutex_unlock(&sv->pend_mu);
    return 0;
}
/* parse qname dari wire query -> paket KCP (atau poll). Return 1 bila ada paket. */
static int query_to_packet(const uint8_t *wire, size_t len, uint8_t *pkt, size_t *pkt_len, uint32_t *conv_out) {
    size_t o = 12; char enc[1024]; size_t enc_len = 0;
    int labels = 0; char labelbuf[8][64]; int labellen[8];
    while (o < len && wire[o] != 0) {
        int l = wire[o++];
        if (o + (size_t)l > len || labels >= 8) return 0;
        memcpy(labelbuf[labels], wire + o, (size_t)l); labellen[labels] = l; labels++;
        o += (size_t)l;
    }
    /* label terakhir-2 adalah domain t.example.com = 3 label; sisanya data */
    int domain_labels = 3;
    for (int i = 0; i < labels - domain_labels; i++) { memcpy(enc + enc_len, labelbuf[i], (size_t)labellen[i]); enc_len += (size_t)labellen[i]; }
    enc[enc_len] = 0;
    for (size_t i = 0; i < enc_len; i++) if (enc[i] >= 'a' && enc[i] <= 'z') enc[i] -= 32;
    uint8_t raw[1024];
    int rawlen = base32_decode(enc, enc_len, raw, sizeof raw);
    if (rawlen < 9) return 0;
    size_t p = 8; /* lewati ClientID */
    int got = 0;
    while (p < (size_t)rawlen) {
        uint8_t b = raw[p++];
        if (b >= 224) { p += b - 224; continue; }
        if (p + b > (size_t)rawlen) break;
        memcpy(pkt, raw + p, b); *pkt_len = b;
        *conv_out = (uint32_t)pkt[0] | ((uint32_t)pkt[1] << 8) | ((uint32_t)pkt[2] << 16) | ((uint32_t)pkt[3] << 24);
        got = 1;
        break; /* 1 paket per query di client kita */
    }
    return got;
}
static int build_response(const uint8_t *query, size_t qlen, const uint8_t *payload, size_t plen, uint8_t *out, size_t cap) {
    /* header + question saja: OPT di additional query TIDAK boleh ikut,
     * nanti dikira answer oleh parser client. */
    if (qlen < 12 || cap < qlen + plen + 64) return -1;
    size_t qend = 12;
    while (qend < qlen && query[qend] != 0) qend += (size_t)query[qend] + 1;
    qend += 1 + 4; /* nol penutup + qtype/qclass */
    if (qend > qlen) return -1;
    memcpy(out, query, qend);
    qlen = qend;
    out[2] = 0x81; out[3] = 0x80;
    out[6] = 0; out[7] = 1;      /* ANCOUNT = 1 */
    out[8] = 0; out[9] = 0; out[10] = 0; out[11] = 0;
    size_t o = qlen;             /* query sudah termasuk question */
    out[o++] = 0xC0; out[o++] = 0x0C;
    out[o++] = 0; out[o++] = 16; /* TXT */
    out[o++] = 0; out[o++] = 1;  /* IN */
    out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 60; /* TTL */
    size_t rdlen_pos = o; o += 2;
    size_t start = o;
    size_t rem = plen;
    const uint8_t *pp = payload;
    if (rem == 0) { out[o++] = 0; }
    while (rem > 0) { size_t c = rem > 255 ? 255 : rem; out[o++] = (uint8_t)c; memcpy(out + o, pp, c); o += c; pp += c; rem -= c; }
    size_t rdlen = o - start;
    out[rdlen_pos] = (uint8_t)(rdlen >> 8); out[rdlen_pos + 1] = (uint8_t)rdlen;
    return (int)o;
}
static void *server_loop(void *arg) {
    struct server *sv = arg;
    uint8_t wire[4096], pkt[512];
    while (1) {
        int n = wq_pop(sv->in, wire, sizeof wire, 200);
        if (n <= 0) continue;
        size_t pkt_len = 0; uint32_t conv = 0;
        int has = query_to_packet(wire, (size_t)n, pkt, &pkt_len, &conv);
        if (has && !sv->started) {
            int mtu = dnstt_kcp_mtu_for_domain(DOMAIN);
            sv->ks = dnstt_kcp_stream_new(conv, mtu, srv_kcp_output, sv);
            sv->started = 1;
        }
        if (has && sv->ks) dnstt_kcp_stream_input(sv->ks, pkt, pkt_len);
        /* beri waktu KCP memproses, lalu kumpulkan paket downstream */
        struct timespec ts = { 0, 30 * 1000 * 1000 }; nanosleep(&ts, NULL);
        uint8_t payload[8192]; size_t plen = 0;
        pthread_mutex_lock(&sv->pend_mu);
        /* Batasi payload per response <= 3500 byte (EDNS 1400 di dunia nyata,
         * dulu 4096); sisa paket menunggu query berikutnya. */
        int used = 0;
        for (int i = 0; i < sv->pend_count; i++) {
            if (plen + 2 + sv->pend_len[i] > 3500 && used > 0) break;
            payload[plen++] = (uint8_t)(sv->pend_len[i] >> 8); payload[plen++] = (uint8_t)sv->pend_len[i];
            memcpy(payload + plen, sv->pend[i], sv->pend_len[i]); plen += sv->pend_len[i];
            used++;
        }
        if (used > 0) {
            memmove(sv->pend, sv->pend + used, (size_t)(sv->pend_count - used) * sizeof sv->pend[0]);
            memmove(sv->pend_len, sv->pend_len + used, (size_t)(sv->pend_count - used) * sizeof sv->pend_len[0]);
            sv->pend_count -= used;
        }
        pthread_mutex_unlock(&sv->pend_mu);
        uint8_t resp[8192];
        int r = build_response(wire, (size_t)n, payload, plen, resp, sizeof resp);
        if (r > 0) wq_push(sv->out, resp, (size_t)r);
    }
    return NULL;
}
/* --- aplikasi server: Noise responder + smux echo --- */
static int frame_read(dnstt_io *io, uint8_t *buf, size_t *len) {
    uint8_t h[2];
    if (io->read_exact(io->ctx, h, 2) != 0) return -1;
    *len = ((size_t)h[0] << 8) | h[1];
    return io->read_exact(io->ctx, buf, *len);
}
static int frame_write(dnstt_io *io, const uint8_t *buf, size_t len) {
    uint8_t h[2] = { (uint8_t)(len >> 8), (uint8_t)len };
    if (io->write_all(io->ctx, h, 2) != 0) return -1;
    return io->write_all(io->ctx, buf, len);
}
struct srv_cipher { void *send_cs, *recv_cs; dnstt_io *under; pthread_mutex_t wmu; };
static int srv_noise_write(void *ctx, const uint8_t *buf, size_t len) {
    struct srv_cipher *sc = ctx;
    static uint8_t enc[65536];
    pthread_mutex_lock(&sc->wmu);
    size_t off = 0; int rc = 0;
    while (off < len) {
        size_t chunk = len - off > 4096 ? 4096 : len - off;
        memcpy(enc, buf + off, chunk);
        NoiseBuffer b; noise_buffer_set_inout(b, enc, chunk, sizeof enc);
        if (noise_cipherstate_encrypt((NoiseCipherState *)sc->send_cs, &b) != NOISE_ERROR_NONE) { rc = -1; break; }
        if (frame_write(sc->under, enc, b.size) != 0) { rc = -1; break; }
        off += chunk;
    }
    pthread_mutex_unlock(&sc->wmu);
    return rc;
}
static int srv_noise_read(void *ctx, uint8_t *buf, size_t len) {
    struct srv_cipher *sc = ctx;
    static uint8_t enc[65536];
    static uint8_t plain[65536]; static size_t plen = 0, poff = 0;
    size_t off = 0;
    while (off < len) {
        if (poff >= plen) {
            size_t elen;
            if (frame_read(sc->under, enc, &elen) != 0) return -1;
            NoiseBuffer b; noise_buffer_set_inout(b, enc, elen, sizeof enc);
            if (noise_cipherstate_decrypt((NoiseCipherState *)sc->recv_cs, &b) != NOISE_ERROR_NONE) return -1;
            memcpy(plain, enc, b.size); plen = b.size; poff = 0;
            if (b.size == 0) continue;
        }
        size_t avail = plen - poff, take = avail < (len - off) ? avail : (len - off);
        memcpy(buf + off, plain + poff, take); poff += take; off += take;
    }
    return 0;
}
static void *server_app(void *arg) {
    struct server *sv = arg;
    while (!sv->started) { struct timespec ts = { 0, 10 * 1000 * 1000 }; nanosleep(&ts, NULL); }
    dnstt_io kio = dnstt_kcp_stream_io(sv->ks);
    /* handshake Noise responder */
    NoiseHandshakeState *hs = NULL;
    if (noise_handshakestate_new_by_name(&hs, "Noise_NK_25519_ChaChaPoly_BLAKE2s", NOISE_ROLE_RESPONDER) != NOISE_ERROR_NONE) return NULL;
    noise_handshakestate_set_prologue(hs, "dnstt 2020-04-13", strlen("dnstt 2020-04-13"));
    NoiseDHState *dh = noise_handshakestate_get_local_keypair_dh(hs);
    noise_dhstate_set_keypair_private(dh, SERVER_PRIV, 32);
    noise_handshakestate_start(hs);
    uint8_t msg[4096]; size_t mlen;
    struct srv_cipher sc; sc.under = &kio; pthread_mutex_init(&sc.wmu, NULL);
    NoiseBuffer mb;
    if (frame_read(&kio, msg, &mlen) != 0) return NULL;
    noise_buffer_set_input(mb, msg, mlen);
    if (noise_handshakestate_read_message(hs, &mb, NULL) != NOISE_ERROR_NONE) { fprintf(stderr, "[server] noise read_message gagal\n"); return NULL; }
    noise_buffer_set_output(mb, msg, sizeof msg);
    if (noise_handshakestate_write_message(hs, &mb, NULL) != NOISE_ERROR_NONE) { fprintf(stderr, "[server] noise write_message gagal\n"); return NULL; }
    if (frame_write(&kio, msg, mb.size) != 0) return NULL;
    NoiseCipherState *cs1, *cs2;
    if (noise_handshakestate_split(hs, &cs1, &cs2) != NOISE_ERROR_NONE) return NULL;
    /* noise-c split sadar peran: argumen pertama = kirim, kedua = terima */
    sc.send_cs = cs1; sc.recv_cs = cs2;
    noise_handshakestate_free(hs);
    fprintf(stderr, "[server] handshake Noise OK\n");
    dnstt_io nio = { &sc, srv_noise_write, srv_noise_read };
    /* smux echo loop */
    for (;;) {
        uint8_t hdr[8];
        if (nio.read_exact(nio.ctx, hdr, 8) != 0) return NULL;
        uint8_t cmd = hdr[1];
        uint16_t len = (uint16_t)(hdr[2] | (hdr[3] << 8));
        uint32_t sid = (uint32_t)hdr[4] | ((uint32_t)hdr[5] << 8) | ((uint32_t)hdr[6] << 16) | ((uint32_t)hdr[7] << 24);
        static uint8_t data[65536];
        if (cmd == 4) { uint8_t upd[8]; if (nio.read_exact(nio.ctx, upd, 8) != 0) return NULL; continue; }
        if (len > 0 && nio.read_exact(nio.ctx, data, len) != 0) return NULL;
        if (cmd == 2) { /* PSH: echo kembali (srv_noise_write sudah mengunci wmu) */
            uint8_t oh[8]; memcpy(oh, hdr, 8);
            if (nio.write_all(nio.ctx, oh, 8) != 0) return NULL;
            if (len > 0 && nio.write_all(nio.ctx, data, len) != 0) return NULL;
        } else if (cmd == 1) { /* FIN: balas FIN */
            uint8_t oh[8]; memcpy(oh, hdr, 8);
            nio.write_all(nio.ctx, oh, 8);
            (void)sid;
        }
    }
    return NULL;
}
/* ================= forwarder lokal (pola sama seperti main.c) ================= */
static dnstt_smux_session *g_smux;
struct conn_ctx { int fd; dnstt_smux_stream *st; };
static void *stream_to_tcp(void *arg) {
    struct conn_ctx *c = arg;
    uint8_t buf[16384];
    for (;;) {
        long n = dnstt_smux_read_some(c->st, buf, sizeof buf);
        if (n <= 0) break;
        size_t off = 0;
        while (off < (size_t)n) { ssize_t w = write(c->fd, buf + off, (size_t)n - off); if (w <= 0) goto done; off += (size_t)w; }
    }
done:
    shutdown(c->fd, SHUT_WR);
    return NULL;
}
static void *handle_conn(void *arg) {
    struct conn_ctx *c = arg;
    c->st = dnstt_smux_open_stream(g_smux);
    if (!c->st) { close(c->fd); free(c); return NULL; }
    pthread_t t; pthread_create(&t, NULL, stream_to_tcp, c); pthread_detach(t);
    uint8_t buf[16384];
    for (;;) {
        ssize_t n = read(c->fd, buf, sizeof buf);
        if (n <= 0) break;
        if (dnstt_smux_write(c->st, buf, (size_t)n) != 0) break;
    }
    dnstt_smux_close_stream(c->st);
    close(c->fd);
    free(c);
    return NULL;
}
/* ================= tes ================= */
static int hexval(char c) { return c <= '9' ? c - '0' : c <= 'f' ? c - 'a' + 10 : c - 'A' + 10; }
static void unhex(const char *s, uint8_t *out, size_t n) { for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(hexval(s[2*i]) * 16 + hexval(s[2*i+1])); }
static int tcp_connect_local(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) { close(fd); return -1; }
    return fd;
}
static int write_all_fd(int fd, const uint8_t *b, size_t n) { size_t o = 0; while (o < n) { ssize_t w = write(fd, b + o, n - o); if (w <= 0) return -1; o += (size_t)w; } return 0; }
static int read_exact_fd(int fd, uint8_t *b, size_t n) { size_t o = 0; while (o < n) { ssize_t r = read(fd, b + o, n - o); if (r <= 0) return -1; o += (size_t)r; } return 0; }
int main(void) {
    unhex("9ef2d8d8a76a79f4c13cd8600ebfe91f9c351daa79363743d3407c2237011262", SERVER_PRIV, 32);
    if (dnstt_noise_pubkey_from_privkey(SERVER_PRIV, SERVER_PUB) != 0) { printf("GAGAL derive pubkey\n"); return 1; }
    static struct wq q_c2s, q_s2c;
    wq_init(&q_c2s); wq_init(&q_s2c);
    static struct server sv;
    memset(&sv, 0, sizeof sv);
    sv.in = &q_c2s; sv.out = &q_s2c;
    pthread_mutex_init(&sv.pend_mu, NULL);
    pthread_t th1, th2;
    pthread_create(&th1, NULL, server_loop, &sv);
    pthread_create(&th2, NULL, server_app, &sv);
    struct pipe_tp ptp = { &q_c2s, &q_s2c };
    dnstt_dns_transport tp = { &ptp, tp_send, tp_recv };
    dnstt_session *sess = dnstt_session_new(&tp, DOMAIN, -1);
    if (!sess) { printf("GAGAL buat sesi\n"); return 1; }
    g_smux = dnstt_session_connect(sess, SERVER_PUB);
    if (!g_smux) { printf("GAGAL handshake sesi (KCP/Noise/smux)\n"); return 1; }
    printf("sesi penuh: OK (KCP lewat wire DNS + Noise + smux tersambung)\n");
    /* listener lokal seperti main.c */
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1; setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in la = {0};
    la.sin_family = AF_INET; la.sin_port = htons(18081);
    inet_pton(AF_INET, "127.0.0.1", &la.sin_addr);
    if (bind(lfd, (struct sockaddr *)&la, sizeof la) != 0 || listen(lfd, 8) != 0) { printf("GAGAL bind lokal\n"); return 1; }
    pthread_t acct;
    void *(*accept_loop)(void *) = NULL;
    (void)accept_loop;
    /* accept loop inline sebagai thread lambda sederhana */
    struct accept_ctx { int lfd; } actx = { lfd };
    extern void *e2e_accept_main(void *);
    (void)actx; (void)acct;
    /* jalan di thread terpisah lewat fungsi di bawah (dideklarasikan manual) */
    pthread_create(&acct, NULL, e2e_accept_main, (void *)(long)lfd);
    /* koneksi 1: pesan pendek */
    int c1 = tcp_connect_local(18081);
    if (c1 < 0) { printf("GAGAL connect lokal 1\n"); return 1; }
    const char *m = "halo embengdns, ini lewat DNS beneran (wire-nya)!";
    if (write_all_fd(c1, (const uint8_t *)m, strlen(m)) != 0) { printf("GAGAL tulis 1\n"); return 1; }
    uint8_t buf[8192];
    if (read_exact_fd(c1, buf, strlen(m)) != 0 || memcmp(buf, m, strlen(m)) != 0) { printf("GAGAL echo 1\n"); return 1; }
    printf("echo TCP lokal -> DNS -> server -> balik: OK (%zu byte)\n", strlen(m));
    /* koneksi 2: 5000 byte pola */
    int c2 = tcp_connect_local(18081);
    if (c2 < 0) { printf("GAGAL connect lokal 2\n"); return 1; }
    static uint8_t big[5000], back[5000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 13 + 5);
    if (write_all_fd(c2, big, sizeof big) != 0) { printf("GAGAL tulis 2\n"); return 1; }
    if (read_exact_fd(c2, back, sizeof back) != 0 || memcmp(big, back, sizeof big) != 0) { printf("GAGAL echo 2\n"); return 1; }
    printf("echo koneksi kedua 5000 byte: OK\n");
    close(c1); close(c2);
    printf("SEMUA TEST E2E TAHAP 5 LULUS\n");
    return 0;
}
void *e2e_accept_main(void *arg) {
    int lfd = (int)(long)arg;
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;
        struct conn_ctx *c = malloc(sizeof *c);
        c->fd = cfd; c->st = NULL;
        pthread_t t;
        if (pthread_create(&t, NULL, handle_conn, c) == 0) pthread_detach(t);
        else { close(cfd); free(c); }
    }
    return NULL;
}
