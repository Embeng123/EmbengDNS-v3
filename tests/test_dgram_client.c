#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
/* Tes integrasi client jalur datagram murni v2 (EmbengDNS v3):
 * sesi client asli + server DNSTT asli (KCP/PSK/enet) lewat
 * transport pipa berisi wire DNS asli; server palsu mencegat query
 * datagram (marker "d0") dan menjawabnya sendiri (echo downstream),
 * query KCP diteruskan ke server asli. UDP sandbox terblokir total,
 * jadi datagram aplikasi lewat IO palsu dalam memori (bukan soket
 * UDP beneran) — kontrak io-nya sama persis dengan yang dipakai
 * main.c untuk soket 127.0.0.1:18081.
 *
 * Yang diuji:
 *  (a) datagram aplikasi -> query datagram (label ".d0." ada; query
 *      KCP tidak bermarker; fragmen bisa didekripsi dengan kunci sesi)
 *  (a2) QUIC 1350 byte: fragmentasi + reassembly ujung-ke-ujung
 *      (MTU TXT ~14 fragmen, MTU 80 = 30 fragmen) + hitung fragmen
 *  (burst) fragmen satu datagram dikirim SERENTAK tanpa menunggu
 *      respons di antaranya (mock transport yang TIDAK menjawab)
 *  (headroom) bila in-flight penuh, datagram dibuang UTUH (fragmen
 *      yang terkirim selalu kelipatan utuh per datagram, tidak pernah
 *      sebagian)
 *  (b) routing ID DNS (respons datagram -> aplikasi; respons KCP ->
 *      KCP; respons ber-id tak dikenal -> KCP, tidak ke aplikasi;
 *      fragmen terpotong antar response tetap tersusun (hold-back))
 *  (c) respons hilang -> datagram berikutnya tetap jalan
 *  (d) poll hanya dikirim saat peer live
 *  (e) datagram oversize dibuang utuh
 *  (f) datagram + trafik TCP bersamaan
 *  (g) jemput instan (Aturan 2): respons berisi data -> poll
 *      berikutnya < 100 ms (target mekanisme 0-5 ms)
 *  (g2) fragmen downstream BELUM lengkap tetap memicu jemput
 *      instan (sisa fragmen diambil tanpa menunggu timer poll)
 *  (h) respons kosong -> tidak ada poll instan beruntun
 *  (router) tahap 2 semua-UDP: semua port publik (termasuk
 *      51820/12345) lewat datagram; tujuan private/multicast/
 *      port 0 dibuang tanpa relay; fallback otomatis per-tujuan
 *      IP:port yang tidak membalas -> relay + hysteresis hukuman
 *      + masa coba datagram lagi; relay mati -> semua tetap
 *      datagram; poll rapat selama peer TURN live
 *  (fb443) fallback 443 via relay (diagnosa #70 §7 #3): frame
 *      kontrol ON/OFF 0.0.0.0:0 + magic; ON -> 443 lewat relay,
 *      OFF -> 443 kembali datagram; relay mati + ON -> 443 tetap
 *      datagram (tidak dibuang); frame non-magic tidak mengubah flag
 *  (first) datagram PERTAMA sesudah sesi up langsung mengalir,
 *      tanpa handshake/registrasi di level datagram
 *
 * Catatan MTU TUN (evaluasi Gemini-3, dokumentasi saja — Kotlin
 * TIDAK diubah): TUN di aplikasi memakai MTU 1500
 * (EmbengVpnService.Builder.setMtu(1500) + hev.yml tunnel.mtu 1500),
 * jadi paket QUIC Initial ~1200-1350 byte muat dalam satu paket TUN
 * dan tiba di pompa sebagai satu datagram 1350 byte. Menurunkan MTU
 * TUN (mis. 1280) hanya memangkas ~1 fragmen per paket QUIC dan
 * berisiko memecah paket TCP jadi lebih banyak segmen; QUIC juga
 * mem-pad Initial minimal 1200 byte (RFC 9000) apa pun MTU-nya.
 * Jadi fragmentasi tetap mekanisme utama; MTU TUN bukan pelengkap
 * yang sepadan di sini. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <poll.h>
#include <time.h>
#include "../src/dnstt_session.h"
#include "../src/dnstt_server.h"
#include "../src/dnstt_psk.h"
#include "../src/dnstt_dgram.h"
#include "../src/dnstt_dns.h"
#include "../src/dnstt_udp_relay.h"
#include "../src/base32.h"
#include "../src/dgram_udp_io.h"

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("GAGAL: " __VA_ARGS__); printf("\n"); fails++; } \
} while (0)
static int section_fails = 0;
#define SECTION_START() do { section_fails = fails; } while (0)
#define SECTION_END(name) printf("%s: %s\n", name, fails == section_fails ? "OK" : "ADA YANG GAGAL")

static const char *DOMAIN = "t.example.com";
static uint8_t SERVER_PRIV[32], SERVER_PUB[32];

/* ================= antrean wire (pola test_udp_relay.c) ================= */
#define WQ_MAX 1024
struct wq { pthread_mutex_t mu; pthread_cond_t cond; uint8_t *data[WQ_MAX]; size_t len[WQ_MAX]; int head, tail, count; };
static void wq_init(struct wq *q) { memset(q, 0, sizeof *q); pthread_mutex_init(&q->mu, NULL); pthread_cond_init(&q->cond, NULL); }
static int wq_push(struct wq *q, const uint8_t *d, size_t n) {
    pthread_mutex_lock(&q->mu);
    if (q->count >= WQ_MAX) { pthread_mutex_unlock(&q->mu); return -1; }
    uint8_t *cp = malloc(n ? n : 1); memcpy(cp, d, n);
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
struct pipe_tp { struct wq *out, *in; };
static int tp_send(void *ctx, const uint8_t *w, size_t n) { struct pipe_tp *p = ctx; return wq_push(p->out, w, n); }
static int tp_recv(void *ctx, uint8_t *w, size_t cap, int tmo) { struct pipe_tp *p = ctx; return wq_pop(p->in, w, cap, tmo); }
struct srv_tp { struct wq *out; };
static int srv_send(void *ctx, const void *addr, size_t addr_len, const uint8_t *w, size_t n) {
    (void)addr; (void)addr_len;
    struct srv_tp *p = ctx;
    return wq_push(p->out, w, n);
}

/* ================= IO aplikasi palsu (dalam memori) ================= */
#define FAKEQ_MAX 128
struct fakeq {
    pthread_mutex_t mu; pthread_cond_t cond;
    uint8_t *data[FAKEQ_MAX]; size_t len[FAKEQ_MAX];
    struct sockaddr_in sender[FAKEQ_MAX];
    int head, tail, count, closed;
    int wake_gen; /* naik tiap fakeq_wake: pop kembali 0 tanpa data */
};
static void fakeq_init(struct fakeq *q) { memset(q, 0, sizeof *q); pthread_mutex_init(&q->mu, NULL); pthread_cond_init(&q->cond, NULL); }
/* Bangunkan pop yang sedang menunggu TANPA data (jemput instan):
 * pop kembali 0 (seolah timeout) supaya pompa memeriksa bendera. */
static void fakeq_wake(struct fakeq *q) {
    pthread_mutex_lock(&q->mu);
    q->wake_gen++;
    pthread_cond_broadcast(&q->cond);
    pthread_mutex_unlock(&q->mu);
}
static int fakeq_push(struct fakeq *q, const uint8_t *d, size_t n, const struct sockaddr_in *s) {
    pthread_mutex_lock(&q->mu);
    if (q->count >= FAKEQ_MAX || q->closed) { pthread_mutex_unlock(&q->mu); return -1; }
    uint8_t *cp = malloc(n ? n : 1); memcpy(cp, d, n);
    q->data[q->tail] = cp; q->len[q->tail] = n;
    if (s) q->sender[q->tail] = *s;
    q->tail = (q->tail + 1) % FAKEQ_MAX; q->count++;
    pthread_cond_signal(&q->cond);
    pthread_mutex_unlock(&q->mu);
    return 0;
}
/* 1 = dapat, 0 = timeout (atau dibangunkan tanpa data), -1 = ditutup. */
static int fakeq_pop(struct fakeq *q, uint8_t *out, size_t cap, size_t *len_out,
                     struct sockaddr_in *sender, int timeout_ms) {
    pthread_mutex_lock(&q->mu);
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000; ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    int gen0 = q->wake_gen;
    while (q->count == 0 && !q->closed) {
        if (pthread_cond_timedwait(&q->cond, &q->mu, &ts) != 0) break;
        if (q->wake_gen != gen0) break; /* dibangunkan tanpa data: kembali 0 */
    }
    int rc = 0;
    if (q->closed) rc = -1;
    else if (q->count > 0) {
        size_t n = q->len[q->head]; if (n > cap) n = cap;
        memcpy(out, q->data[q->head], n); *len_out = n;
        if (sender) *sender = q->sender[q->head];
        free(q->data[q->head]);
        q->head = (q->head + 1) % FAKEQ_MAX; q->count--;
        rc = 1;
    }
    pthread_mutex_unlock(&q->mu);
    return rc;
}
static int fakeq_count(struct fakeq *q) {
    pthread_mutex_lock(&q->mu);
    int n = q->count;
    pthread_mutex_unlock(&q->mu);
    return n;
}
struct fake_app {
    struct fakeq in, out;
    struct sockaddr_in app_sender; /* pengirim tetap: aplikasi di 127.0.0.1:40001 */
    /* Suntik kegagalan recv (ketahanan pompa, diagnosa #63): selama
     * fail_times > 0, recv mengembalikan -1 dengan errno=fail_errno
     * tanpa menyentuh antrean — lalu kembali normal. */
    int fail_times;
    int fail_errno;
};
static int fake_app_recv(void *ctx, uint8_t *buf, size_t cap, size_t *len_out,
                         struct sockaddr_in *sender, int timeout_ms) {
    struct fake_app *f = ctx;
    if (f->fail_times > 0) {
        f->fail_times--;
        errno = f->fail_errno;
        return -1;
    }
    return fakeq_pop(&f->in, buf, cap, len_out, sender, timeout_ms);
}
static int fake_app_send(void *ctx, const struct sockaddr_in *dst,
                         const uint8_t *buf, size_t len) {
    struct fake_app *f = ctx;
    return fakeq_push(&f->out, buf, len, dst);
}
static void fake_app_close(void *ctx) {
    struct fake_app *f = ctx;
    pthread_mutex_lock(&f->in.mu); f->in.closed = 1; pthread_cond_broadcast(&f->in.cond); pthread_mutex_unlock(&f->in.mu);
}
static void fake_app_wake(void *ctx) {
    struct fake_app *f = ctx;
    fakeq_wake(&f->in);
}
static void fake_app_inject(struct fake_app *f, const uint8_t *dgram, size_t n) {
    /* Pengirim dicatat sebagai app_sender (pompa memakai portnya
     * sebagai app_port di header fragmen + peta peer). */
    fakeq_push(&f->in, dgram, n, &f->app_sender);
}
/* Tunggu satu datagram balasan di antrean out (timeout ms). 1 = dapat. */
static int fake_app_wait_out(struct fake_app *f, uint8_t *out, size_t cap, size_t *len_out, int timeout_ms) {
    int r = fakeq_pop(&f->out, out, cap, len_out, NULL, timeout_ms);
    return r == 1;
}

/* ================= tangkapan query client ================= */
#define CAP_MAX 4096
struct cap_entry {
    int is_dgram;
    uint16_t dns_id;
    char qname[512];
    uint8_t pkt[512];
    size_t pkt_len;
    uint8_t wire[1024];
    size_t wire_len;
};
struct capture {
    pthread_mutex_t mu;
    struct cap_entry e[CAP_MAX];
    int count;
};
static void cap_init(struct capture *c) { memset(c, 0, sizeof *c); pthread_mutex_init(&c->mu, NULL); }
static void cap_add(struct capture *c, const struct cap_entry *e) {
    pthread_mutex_lock(&c->mu);
    if (c->count < CAP_MAX) c->e[c->count++] = *e;
    pthread_mutex_unlock(&c->mu);
}
static int cap_count(struct capture *c) {
    pthread_mutex_lock(&c->mu);
    int n = c->count;
    pthread_mutex_unlock(&c->mu);
    return n;
}
static int cap_count_dgram(struct capture *c) {
    pthread_mutex_lock(&c->mu);
    int n = 0;
    for (int i = 0; i < c->count; i++) if (c->e[i].is_dgram) n++;
    pthread_mutex_unlock(&c->mu);
    return n;
}
/* Jumlah fragmen DATA (bukan poll) yang tertangkap. */
static int cap_count_data_frags(struct capture *c) {
    pthread_mutex_lock(&c->mu);
    int n = 0;
    for (int i = 0; i < c->count; i++) {
        if (!c->e[i].is_dgram || c->e[i].pkt_len < 10) continue;
        if (c->e[i].pkt[9] != 0) n++; /* frag_total != 0 */
    }
    pthread_mutex_unlock(&c->mu);
    return n;
}
static int cap_count_polls(struct capture *c) {
    pthread_mutex_lock(&c->mu);
    int n = 0;
    for (int i = 0; i < c->count; i++) {
        if (!c->e[i].is_dgram || c->e[i].pkt_len < 10) continue;
        if (c->e[i].pkt[9] == 0) n++;
    }
    pthread_mutex_unlock(&c->mu);
    return n;
}

/* ================= decode query wire -> qname + paket ================= */
/* Ambil qname (dotted) + paket terdekode dari wire query client.
 * Return 0 ok. is_dgram_out = 1 bila label data terakhir "d0". */
static int query_decode(const uint8_t *wire, size_t len, char *qname_out, size_t qcap,
                        uint8_t *pkt_out, size_t *pkt_len_out, int *is_dgram_out) {
    if (len < 12) return -1;
    /* qname dotted */
    size_t o = 12, qn = 0;
    char labels[16][64];
    int labellen[16], nlab = 0;
    while (o < len && wire[o] != 0) {
        int l = wire[o++];
        if (l > 63 || o + (size_t)l > len || nlab >= 16) return -1;
        memcpy(labels[nlab], wire + o, (size_t)l); labellen[nlab] = l; nlab++;
        o += (size_t)l;
    }
    for (int i = 0; i < nlab; i++) {
        if (qn > 0) { if (qn + 1 >= qcap) return -1; qname_out[qn++] = '.'; }
        if (qn + (size_t)labellen[i] >= qcap) return -1;
        memcpy(qname_out + qn, labels[i], (size_t)labellen[i]); qn += (size_t)labellen[i];
    }
    qname_out[qn] = 0;
    /* label data terakhir "d0"? (sebelum 3 label domain) */
    int is_dg = 0;
    if (nlab >= 4) {
        int li = nlab - 4;
        if (labellen[li] == 2 && (labels[li][0] == 'd' || labels[li][0] == 'D') &&
            labels[li][1] == '0')
            is_dg = 1;
    }
    if (is_dgram_out) *is_dgram_out = is_dg;
    /* gabung label data -> base32 -> payload */
    int ndata = nlab - 3 - (is_dg ? 1 : 0);
    if (ndata < 0) return -1;
    char enc[1024]; size_t e = 0;
    for (int i = 0; i < ndata; i++) {
        if (e + (size_t)labellen[i] > sizeof enc) return -1;
        memcpy(enc + e, labels[i], (size_t)labellen[i]); e += (size_t)labellen[i];
    }
    for (size_t i = 0; i < e; i++) if (enc[i] >= 'a' && enc[i] <= 'z') enc[i] -= 32;
    uint8_t raw[1024];
    int rawlen = base32_decode(enc, e, raw, sizeof raw);
    if (rawlen < 10) return -1;
    size_t p = 8; /* ClientID */
    uint8_t b = raw[p++];
    if (b >= 224) { p += (size_t)(b - 224); }
    if (p >= (size_t)rawlen) return -1;
    size_t plen = raw[p++];
    if (p + plen > (size_t)rawlen) return -1;
    if (plen > 512) return -1;
    memcpy(pkt_out, raw + p, plen);
    *pkt_len_out = plen;
    return 0;
}

/* ================= server palsu: cegat dgram, teruskan KCP ================= */
enum srv_mode { SRV_ECHO, SRV_SWALLOW, SRV_SPLIT };
struct env {
    struct wq q_c2s, q_s2c;
    struct pipe_tp ptp;
    struct srv_tp stp;
    dnstt_server *sv;
    dnstt_session *sess;
    dnstt_enet_session *enet;
    struct capture cap;
    struct fake_app app;
    /* state mode server (ditulis thread tes, dibaca thread server) */
    pthread_mutex_t mode_mu;
    enum srv_mode mode;
    /* kunci sesi (diisi thread tes sesudah handshake) */
    dnstt_dgram_cipher *srv_up, *srv_down; /* up=decrypt client, down=encrypt downstream */
    /* reassembly upstream sisi server (ECHO): satu datagram berjalan */
    uint8_t up_buf[256 * 512]; /* slot per fragmen (plaintext <= 188) */
    size_t up_flen[256];
    uint8_t up_got[256];
    uint32_t up_id;
    uint8_t up_total, up_n;
    size_t up_len;
    uint8_t up_ip[4];
    uint16_t up_port, up_app_port;
    int up_active;
    /* downstream tertunda (SPLIT): stream framed + offset + potongan pertama */
    uint8_t pend[8192];
    size_t pend_len, pend_off, split_at;
    int pend_active;
};
static void env_mode_set(struct env *e, enum srv_mode m) {
    pthread_mutex_lock(&e->mode_mu);
    e->mode = m;
    pthread_mutex_unlock(&e->mode_mu);
}
static enum srv_mode env_mode_get(struct env *e) {
    pthread_mutex_lock(&e->mode_mu);
    enum srv_mode m = e->mode;
    pthread_mutex_unlock(&e->mode_mu);
    return m;
}
/* Bangun response TXT berisi payload (framed stream / potongannya)
 * untuk query qi, kirim ke antrean s2c. */
static void srv_answer(struct env *e, const dnstt_query_info *qi,
                       const uint8_t *payload, size_t plen) {
    uint8_t resp[8192];
    int r = dnstt_server_build_response(qi, DNSTT_MODE_TXT, payload, plen, resp, sizeof resp);
    if (r > 0) wq_push(&e->q_s2c, resp, (size_t)r);
}
/* Fragmen downstream dari satu datagram utuh (budget mode TXT),
 * dibingkai {u16 len, frag}* ke buf. Return panjang framed / -1. */
static long srv_build_downstream(struct env *e, const uint8_t *data, size_t len,
                                 uint32_t id, const uint8_t ip[4], uint16_t port, uint16_t app_port,
                                 uint8_t *out, size_t cap) {
    size_t budget = dnstt_dgram_max_plaintext_down(DNSTT_MODE_TXT);
    if (budget == 0) return -1;
    size_t nf = len == 0 ? 1 : (len + budget - 1) / budget;
    if (nf > 255) return -1;
    size_t off = 0, o = 0;
    uint8_t frag[8192];
    for (size_t i = 0; i < nf; i++) {
        size_t chunk = len - off > budget ? budget : len - off;
        long fl = dnstt_dgram_encrypt(e->srv_down, id, (uint8_t)i, (uint8_t)nf,
                                      ip, port, app_port, data + off, chunk,
                                      frag, sizeof frag);
        if (fl < 0) return -1;
        if (o + 2 + (size_t)fl > cap) return -1;
        out[o++] = (uint8_t)(fl >> 8); out[o++] = (uint8_t)fl;
        memcpy(out + o, frag, (size_t)fl); o += (size_t)fl;
        off += chunk;
    }
    return (long)o;
}
static void *srv_pump_main(void *arg) {
    struct env *e = arg;
    uint8_t wire[8192];
    int token = 1;
    for (;;) {
        int n = wq_pop(&e->q_c2s, wire, sizeof wire, 200);
        if (n <= 0) continue;
        dnstt_query_info qi;
        if (dnstt_server_parse_query(wire, (size_t)n, DOMAIN, 1232, 0, &qi) != 0) continue;
        /* Tangkap query untuk asersi tes (qname + paket + wire). */
        struct cap_entry ce;
        memset(&ce, 0, sizeof ce);
        ce.dns_id = qi.id;
        if ((size_t)n <= sizeof ce.wire) { memcpy(ce.wire, wire, (size_t)n); ce.wire_len = (size_t)n; }
        if (query_decode(wire, (size_t)n, ce.qname, sizeof ce.qname,
                         ce.pkt, &ce.pkt_len, &ce.is_dgram) == 0)
            cap_add(&e->cap, &ce);
        if (!qi.is_dgram) {
            /* KCP: teruskan ke server asli. */
            dnstt_server_input(e->sv, &token, sizeof token, wire, (size_t)n);
            continue;
        }
        /* --- query datagram --- */
        enum srv_mode m = env_mode_get(e);
        if (m == SRV_SWALLOW) continue; /* hilang: tanpa jawaban apa pun */
        if (m == SRV_SPLIT && e->pend_active) {
            /* Kirim potongan pending berikutnya (pertama = split_at). */
            size_t remain = e->pend_len - e->pend_off;
            size_t take = e->pend_off == 0 ? e->split_at : remain;
            if (take > remain) take = remain;
            srv_answer(e, &qi, e->pend + e->pend_off, take);
            e->pend_off += take;
            if (e->pend_off >= e->pend_len) e->pend_active = 0;
            continue;
        }
        /* ECHO (atau SPLIT tanpa pending): urai fragmen upstream. */
        if (ce.pkt_len >= DNSTT_DGRAM_HDR_LEN && e->srv_up &&
            dnstt_dgram_is_poll(ce.pkt, ce.pkt_len)) {
            srv_answer(e, &qi, NULL, 0); /* poll -> jawaban kosong */
            continue;
        }
        if (ce.pkt_len < DNSTT_DGRAM_HDR_LEN || !e->srv_up) { srv_answer(e, &qi, NULL, 0); continue; }
        uint32_t id = 0; uint8_t fi = 0, ft = 0, ip[4] = {0,0,0,0};
        uint16_t pp = 0, ap = 0;
        static uint8_t pt[DNSTT_DGRAM_MAX_PLAINTEXT];
        long plen = dnstt_dgram_decrypt(e->srv_up, ce.pkt, ce.pkt_len, &id, &fi, &ft,
                                        ip, &pp, &ap, pt, sizeof pt);
        if (plen < 0 || ft == 0) { srv_answer(e, &qi, NULL, 0); continue; }
        /* Kumpulkan fragmen; bila lengkap, echo sebagai downstream. */
        if (!e->up_active || e->up_id != id) {
            memset(e->up_got, 0, sizeof e->up_got);
            memset(e->up_flen, 0, sizeof e->up_flen);
            e->up_active = 1; e->up_id = id; e->up_total = ft; e->up_n = 0; e->up_len = 0;
            memcpy(e->up_ip, ip, 4); e->up_port = pp; e->up_app_port = ap;
        }
        if (fi < ft && !e->up_got[fi] && (size_t)plen <= 512) {
            e->up_got[fi] = 1; e->up_n++;
            e->up_flen[fi] = (size_t)plen;
            memcpy(e->up_buf + (size_t)fi * 512, pt, (size_t)plen);
        }
        if (e->up_n < e->up_total) { srv_answer(e, &qi, NULL, 0); continue; }
        /* Lengkap: susun menurut idx. */
        static uint8_t reasm[DNSTT_DGRAM_MAX_PLAINTEXT];
        size_t rlen = 0;
        int bad = 0;
        for (int i = 0; i < e->up_total; i++) {
            if (!e->up_got[i] || rlen + e->up_flen[i] > sizeof reasm) { bad = 1; break; }
            memcpy(reasm + rlen, e->up_buf + (size_t)i * 512, e->up_flen[i]);
            rlen += e->up_flen[i];
        }
        e->up_active = 0;
        if (bad) { srv_answer(e, &qi, NULL, 0); continue; }
        static uint8_t framed[8192];
        long flen = srv_build_downstream(e, reasm, rlen, id, e->up_ip, e->up_port, e->up_app_port,
                                         framed, sizeof framed);
        if (flen < 0) { srv_answer(e, &qi, NULL, 0); continue; }
        if (m == SRV_SPLIT) {
            /* Tahan downstream; potongan PERTAMA dikirim langsung di
             * respons ini, sisanya pada query berikut (poll) —
             * menguji hold-back fragmen terpotong client dan jemput
             * instan fragmen belum lengkap (g2). */
            if ((size_t)flen > sizeof e->pend) { srv_answer(e, &qi, NULL, 0); continue; }
            memcpy(e->pend, framed, (size_t)flen);
            e->pend_len = (size_t)flen; e->pend_off = 0; e->pend_active = 1;
            size_t take = e->split_at < e->pend_len ? e->split_at : e->pend_len;
            srv_answer(e, &qi, e->pend, take);
            e->pend_off = take;
            if (e->pend_off >= e->pend_len) e->pend_active = 0;
            continue;
        }
        srv_answer(e, &qi, framed, (size_t)flen);
    }
    return NULL;
}

/* ================= bantu tunggu ================= */
static void msleep(int ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}
/* Jam monotonik (ms) untuk mengukur jeda jemput instan. */
static long now_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
/* ---- pasangan enet dalam memori (socketpair AF_UNIX, bukan UDP) ---- */
static int sp_write(void *ctx, const uint8_t *b, size_t n) {
    int fd = *(int *)ctx; size_t off = 0;
    while (off < n) { ssize_t w = write(fd, b + off, n - off); if (w <= 0) return -1; off += (size_t)w; }
    return 0;
}
static int sp_read(void *ctx, uint8_t *b, size_t n) {
    int fd = *(int *)ctx; size_t off = 0;
    while (off < n) { ssize_t r = read(fd, b + off, n - off); if (r <= 0) return -1; off += (size_t)r; }
    return 0;
}

/* Pasangan endpoint ENet langsung (pengganti pasangan smux socketpair):
 * output satu sisi langsung jadi input sisi lain. */
static dnstt_enet_session *g_pair_c, *g_pair_s;
static int pair_out_c(const uint8_t *pkt, size_t len, void *user) {
    (void)user;
    return g_pair_s ? dnstt_enet_input(g_pair_s, pkt, len) : -1;
}
static int pair_out_s(const uint8_t *pkt, size_t len, void *user) {
    (void)user;
    return g_pair_c ? dnstt_enet_input(g_pair_c, pkt, len) : -1;
}
static void *pair_srv_main(void *arg) {
    (void)arg;
    uint8_t psk[32]; memset(psk, 0x5A, sizeof psk);
    dnstt_enet_handshake(g_pair_s, psk, dnstt_now_ms() + 30000, NULL);
    return NULL;
}
/* Baca persis len byte dari stream, batas timeout_ms. 0 ok,
 * -1 timeout / FIN / error. */
static int stream_read_full_timeout(dnstt_enet_stream *st, uint8_t *buf, size_t len, int timeout_ms) {
    size_t got = 0;
    long t0 = now_mono_ms();
    while (got < len) {
        long remain = (long)timeout_ms - (now_mono_ms() - t0);
        if (remain <= 0) return -1;
        long r = dnstt_enet_read_some_timeout(st, buf + got, len - got, remain > 100 ? 100 : (int)remain);
        if (r == -2) continue; /* timeout per panggilan: coba lagi */
        if (r <= 0) return -1; /* FIN/EOF/error */
        got += (size_t)r;
    }
    return 0;
}
static int hexval(char c) { return c <= '9' ? c - '0' : c <= 'f' ? c - 'a' + 10 : c - 'A' + 10; }
static void unhex(const char *s, uint8_t *out, size_t n) { for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(hexval(s[2*i]) * 16 + hexval(s[2*i+1])); }

/* ================= echo TCP upstream (pola test_udp_relay.c) ================= */
static void *echo_conn(void *arg) {
    int fd = (int)(long)arg;
    uint8_t buf[8192];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n <= 0) break;
        size_t off = 0;
        while (off < (size_t)n) { ssize_t w = write(fd, buf + off, (size_t)n - off); if (w <= 0) goto out; off += (size_t)w; }
    }
out:
    close(fd);
    return NULL;
}
static void *echo_main(void *arg) {
    int lfd = (int)(long)arg;
    for (;;) {
        int c = accept(lfd, NULL, NULL);
        if (c < 0) continue;
        pthread_t t;
        if (pthread_create(&t, NULL, echo_conn, (void *)(long)c) == 0) pthread_detach(t);
        else close(c);
    }
    return NULL;
}
static int tcp_listen(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 16) != 0) { close(fd); return -1; }
    return fd;
}

/* ================= setup env ================= */
static int env_setup(struct env *e, int mtu) {
    memset(e, 0, sizeof *e);
    wq_init(&e->q_c2s); wq_init(&e->q_s2c);
    cap_init(&e->cap);
    fakeq_init(&e->app.in); fakeq_init(&e->app.out);
    memset(&e->app.app_sender, 0, sizeof e->app.app_sender);
    e->app.app_sender.sin_family = AF_INET;
    e->app.app_sender.sin_port = htons(40001);
    inet_pton(AF_INET, "127.0.0.1", &e->app.app_sender.sin_addr);
    pthread_mutex_init(&e->mode_mu, NULL);
    e->mode = SRV_ECHO;
    e->stp.out = &e->q_s2c;
    dnstt_server_transport transport = { &e->stp, srv_send };
    e->sv = dnstt_server_new(&transport, DOMAIN, SERVER_PRIV, "127.0.0.1:19011", DNSTT_MODE_TXT, 1232);
    if (!e->sv) return -1;
    pthread_t pt;
    if (pthread_create(&pt, NULL, srv_pump_main, e) != 0) return -1;
    pthread_detach(pt);
    e->ptp.out = &e->q_c2s; e->ptp.in = &e->q_s2c;
    dnstt_dns_transport tp = { &e->ptp, tp_send, tp_recv };
    e->sess = dnstt_session_new(&tp, DOMAIN, mtu);
    if (!e->sess) return -1;
    e->enet = dnstt_session_connect(e->sess, SERVER_PUB);
    if (!e->enet) return -1;
    /* Kunci sesi untuk cipher server (kunci sama kedua sisi). */
    uint8_t key[32];
    if (dnstt_session_dgram_key(e->sess, key) != 0) return -1;
    e->srv_up = dnstt_dgram_cipher_new(key, 0);
    e->srv_down = dnstt_dgram_cipher_new(key, 1);
    memset(key, 0, sizeof key);
    if (!e->srv_up || !e->srv_down) return -1;
    return 0;
}

/* Tunggu jumlah fragmen data tertangkap >= baseline+want (timeout ms). */
static int wait_data_frags(struct capture *c, int baseline, int want, int timeout_ms) {
    for (int t = 0; t < timeout_ms; t += 20) {
        if (cap_count_data_frags(c) >= baseline + want) return 1;
        msleep(20);
    }
    return cap_count_data_frags(c) >= baseline + want;
}
static int wait_polls(struct capture *c, int baseline, int want, int timeout_ms) {
    for (int t = 0; t < timeout_ms; t += 20) {
        if (cap_count_polls(c) >= baseline + want) return 1;
        msleep(20);
    }
    return cap_count_polls(c) >= baseline + want;
}
/* Hitung fragmen data per dgram_id di entri capture mulai from_idx.
 * ids/counts diisi (maks max_ids). Return jumlah id berbeda. */
static int tally_new_frags(struct capture *c, int from_idx, uint32_t *ids, int *counts, int max_ids) {
    int nids = 0;
    pthread_mutex_lock(&c->mu);
    for (int i = from_idx; i < c->count; i++) {
        if (!c->e[i].is_dgram || c->e[i].pkt_len < 10) continue;
        if (c->e[i].pkt[9] == 0) continue; /* poll */
        uint32_t id = ((uint32_t)c->e[i].pkt[4] << 24) | ((uint32_t)c->e[i].pkt[5] << 16) |
                      ((uint32_t)c->e[i].pkt[6] << 8) | c->e[i].pkt[7];
        int k;
        for (k = 0; k < nids; k++) if (ids[k] == id) break;
        if (k == nids) {
            if (nids >= max_ids) break;
            ids[nids] = id; counts[nids] = 0; nids++;
        }
        counts[k]++;
    }
    pthread_mutex_unlock(&c->mu);
    return nids;
}
/* Susun ulang fragmen satu dgram_id dari capture (dekripsi, urut idx). */
static int reassemble_captured(struct capture *c, int from_idx, uint32_t id,
                               const uint8_t key[32], uint8_t *out, size_t cap, size_t *out_len) {
    dnstt_dgram_cipher *dec = dnstt_dgram_cipher_new(key, 0);
    if (!dec) return -1;
    uint8_t frags[256][512];
    size_t flen[256];
    uint8_t seen[256];
    memset(seen, 0, sizeof seen);
    int total = -1, got = 0;
    pthread_mutex_lock(&c->mu);
    for (int i = from_idx; i < c->count; i++) {
        if (!c->e[i].is_dgram || c->e[i].pkt_len < 10) continue;
        if (c->e[i].pkt[9] == 0) continue;
        uint32_t fid = ((uint32_t)c->e[i].pkt[4] << 24) | ((uint32_t)c->e[i].pkt[5] << 16) |
                       ((uint32_t)c->e[i].pkt[6] << 8) | c->e[i].pkt[7];
        if (fid != id) continue;
        uint8_t fi = c->e[i].pkt[8], ft = c->e[i].pkt[9];
        if (fi >= 250) continue;
        if (total < 0) total = ft;
        if (seen[fi]) continue;
        uint8_t pt[512];
        long dl = dnstt_dgram_decrypt(dec, c->e[i].pkt, c->e[i].pkt_len,
                                      NULL, NULL, NULL, NULL, NULL, NULL, pt, sizeof pt);
        if (dl < 0) continue;
        if ((size_t)dl > sizeof frags[0]) continue;
        memcpy(frags[fi], pt, (size_t)dl); flen[fi] = (size_t)dl;
        seen[fi] = 1; got++;
    }
    pthread_mutex_unlock(&c->mu);
    dnstt_dgram_cipher_free(dec);
    if (total < 0 || got != total) return -1;
    size_t o = 0;
    for (int i = 0; i < total; i++) {
        if (!seen[i] || o + flen[i] > cap) return -1;
        memcpy(out + o, frags[i], flen[i]); o += flen[i];
    }
    *out_len = o;
    return 0;
}
/* Buang semua datagram balasan yang sudah antre di out queue. */
static void drain_app_out(struct fake_app *f) {
    uint8_t tmp[8192]; size_t l = 0;
    while (fakeq_pop(&f->out, tmp, sizeof tmp, &l, NULL, 0) == 1) { }
}
/* Tunggu echo aplikasi yang isinya == payload (src ip/port cocok). */
static int expect_app_echo(struct fake_app *f, const uint8_t ip[4], uint16_t port,
                           const uint8_t *payload, size_t plen, int timeout_ms) {
    uint8_t buf[6 + DNSTT_DGRAM_MAX_PLAINTEXT];
    size_t len = 0;
    if (!fake_app_wait_out(f, buf, sizeof buf, &len, timeout_ms)) return 0;
    uint8_t bip[4]; uint16_t bport; const uint8_t *bpl; size_t bplen;
    if (dnstt_udp_app_parse(buf, len, bip, &bport, &bpl, &bplen) != 0) return 0;
    return memcmp(bip, ip, 4) == 0 && bport == port && bplen == plen &&
           (plen == 0 || memcmp(bpl, payload, plen) == 0);
}
/* Kirim frame kontrol fallback-443 (0.0.0.0:0 + magic persis) ke pompa. */
static void fb443_control(struct fake_app *f, const char *magic) {
    static const uint8_t zero_ip[4] = { 0, 0, 0, 0 };
    uint8_t dg[6 + 32];
    long n = dnstt_udp_app_build(zero_ip, 0, (const uint8_t *)magic, strlen(magic), dg, sizeof dg);
    if (n > 0) fake_app_inject(f, dg, (size_t)n);
}
/* Baca satu frame relay dari sst, cocokkan ip/port/payload. 1 = cocok. */
static int fb443_expect_relay_frame(dnstt_enet_stream *sst, const uint8_t ip[4], uint16_t port,
                                    const uint8_t *payload, size_t plen, int timeout_ms) {
    uint8_t hdr[8];
    if (stream_read_full_timeout(sst, hdr, 8, timeout_ms) != 0) return 0;
    uint8_t rip[4]; uint16_t rport, rplen;
    if (dnstt_udp_frame_decode_hdr(hdr, rip, &rport, &rplen) != 0) return 0;
    if (memcmp(rip, ip, 4) != 0 || rport != port || rplen != plen) return 0;
    static uint8_t rpay[2048];
    if (plen > sizeof rpay) return 0;
    if (stream_read_full_timeout(sst, rpay, (size_t)rplen, timeout_ms) != 0) return 0;
    return plen == 0 || memcmp(rpay, payload, plen) == 0;
}
/* Buang semua frame relay yang antre di sst (dipakai sesudah frame
 * biasa ke 0.0.0.0:0 — frame itu JALAN ke relay (port 0), jadi harus
 * dikuras supaya tidak terbaca sebagai frame 443 berikutnya). */
static void fb443_drain_relay(dnstt_enet_stream *sst) {
    for (;;) {
        uint8_t hdr[8];
        if (stream_read_full_timeout(sst, hdr, 8, 500) != 0) return;
        uint8_t rip[4]; uint16_t rport, rplen;
        if (dnstt_udp_frame_decode_hdr(hdr, rip, &rport, &rplen) != 0) return;
        static uint8_t tmp[2048];
        size_t left = rplen;
        while (left > 0) {
            size_t chunk = left > sizeof tmp ? sizeof tmp : left;
            if (stream_read_full_timeout(sst, tmp, chunk, 500) != 0) return;
            left -= chunk;
        }
    }
}
/* Total datagram yang dibuang pompa (semua sebab) — frame kontrol
 * tidak boleh menambah angka ini. */
static uint64_t fb443_total_drops(dnstt_session *sess) {
    uint64_t a = 0, b = 0, c = 0, d = 0, e2 = 0;
    if (dnstt_session_dgram_drop_stats(sess, &a, &b, &c, &d, &e2) != 0) return (uint64_t)-1;
    return a + b + c + d + e2;
}

/* ================= main ================= */
/* Posisi akhir file tangkapan stderr saat ini (dipakai membatasi
 * pencarian heartbeat ke baris yang tercetak sesudah titik ini —
 * pompa env lain juga mencetak heartbeat, jadi pencarian harus
 * dibatasi waktu). */
static long stderr_capture_end(const char *path) {
    FILE *f = fopen(path, "a+");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long off = ftell(f);
    fclose(f);
    return off < 0 ? 0 : off;
}
/* Hitung baris heartbeat ".h ..." di file tangkapan stderr, mulai
 * dari offset from_off. Format .h (dnstt_session.c): .h live polls
 * rx eintr drops down expired noslot peer other cap relay loss sent
 * eval. Tiap pompa punya rx berbeda, jadi ini membedakan heartbeat
 * pompa env nyata dari pompa env lain. */
static int heartbeat_fields(const char *line, unsigned long long v[14]) {
    return sscanf(line, ".h %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                  &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6],
                  &v[7], &v[8], &v[9], &v[10], &v[11], &v[12], &v[13]) == 14;
}
static int count_heartbeat_with_rx(const char *path, uint64_t rx, long from_off) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (from_off > 0) fseek(f, from_off, SEEK_SET);
    char line[512];
    int n = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long v[14];
        if (heartbeat_fields(line, v) && v[2] == (unsigned long long)rx) n++;
    }
    fclose(f);
    return n;
}
/* Seperti di atas, tapi baris heartbeat harus memuat rx yang sama
 * DAN cap yang sama (fluktuasi #68: cap in-flight harus tercetak di
 * heartbeat supaya sawtooth bisa dibuktikan dari log HP). */
static int count_heartbeat_with_rx_cap(const char *path, uint64_t rx, int cap, long from_off) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (from_off > 0) fseek(f, from_off, SEEK_SET);
    char line[512];
    int n = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long v[14];
        if (heartbeat_fields(line, v) && v[2] == (unsigned long long)rx &&
            v[10] == (unsigned long long)cap) n++;
    }
    fclose(f);
    return n;
}
/* Hitung baris heartbeat pompa dengan counter relay 443 >= 1
 * (field ke-12 format .h; diagnosa #70 §7 #3). */
static int count_heartbeat_with_relay443(const char *path, long from_off) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (from_off > 0) fseek(f, from_off, SEEK_SET);
    char line[512];
    int n = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long v[14];
        if (heartbeat_fields(line, v) && v[11] >= 1) n++;
    }
    fclose(f);
    return n;
}
static volatile pid_t g_child_pid = 0;
static void watchdog_handler(int sig) {
    (void)sig;
    printf("WATCHDOG: tes menggantung, dibunuh\n");
    fflush(stdout);
    if (g_child_pid > 0) kill(g_child_pid, SIGKILL);
    _exit(1);
}

int main(void) {
    signal(SIGALRM, watchdog_handler);
    alarm(180);
    /* Tangkap stderr (log mesin) ke file supaya tes bisa memeriksa
     * baris heartbeat pompa — stdout tetap ke terminal. */
    int errfd = open("/tmp/test_dgram_client.stderr", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (errfd >= 0) { dup2(errfd, STDERR_FILENO); if (errfd != STDERR_FILENO) close(errfd); }
    unhex("9ef2d8d8a76a79f4c13cd8600ebfe91f9c351daa79363743d3407c2237011262", SERVER_PRIV, 32);
    memcpy(SERVER_PUB, SERVER_PRIV, 32); /* PSK sama dua sisi */
    int efd = tcp_listen(19011);
    if (efd < 0) { printf("GAGAL listen echo 19011\n"); return 1; }
    pthread_t et;
    pthread_create(&et, NULL, echo_main, (void *)(long)efd);
    pthread_detach(et);

    static struct env e;
    if (env_setup(&e, -1) != 0) { printf("GAGAL setup sesi TXT\n"); return 1; }
    printf("handshake client <-> server: OK\n");
    CHECK(dnstt_session_dgram_ready(e.sess) == 1, "jalur datagram tidak ready sesudah handshake");
    dnstt_dgram_app_io io = { &e.app, fake_app_recv, fake_app_send, fake_app_close, fake_app_wake };
    CHECK(dnstt_session_start_dgram_pump(e.sess, &io) == 0, "pompa datagram gagal dinyalakan");
    CHECK(dnstt_session_start_dgram_pump(e.sess, &io) != 0, "pompa kedua lolos (harus ditolak)");

    /* ---------- (d) poll hanya saat peer live ---------- */
    SECTION_START();
    printf("== (d) poll hanya saat peer live ==\n");
    msleep(1500);
    CHECK(cap_count_dgram(&e.cap) == 0, "poll datagram terkirim padahal belum ada peer (n=%d)", cap_count_dgram(&e.cap));
    SECTION_END("(d) poll hanya saat peer live");

    /* ---------- (first)+(a) datagram pertama langsung mengalir ---------- */
    SECTION_START();
    printf("== (first)+(a) datagram pertama + marker d0 ==\n");
    static uint8_t dg1[6 + 64];
    uint8_t dst1[4] = { 8, 8, 8, 8 };
    const char *p1 = "halo-quic-pertama";
    long n1 = dnstt_udp_app_build(dst1, 53, (const uint8_t *)p1, strlen(p1), dg1, sizeof dg1);
    CHECK(n1 > 0, "app build datagram pertama");
    int dgram_before = cap_count_dgram(&e.cap);
    int data_before = cap_count_data_frags(&e.cap);
    fake_app_inject(&e.app, dg1, (size_t)n1);
    /* Tunggu 1 query datagram. */
    int ok = 0;
    for (int t = 0; t < 5000; t += 20) {
        if (cap_count_dgram(&e.cap) > dgram_before) { ok = 1; break; }
        msleep(20);
    }
    CHECK(ok, "datagram pertama tidak mengalir (tidak ada query d0)");
    /* Periksa query datagram pertama: marker + isi fragmen. */
    pthread_mutex_lock(&e.cap.mu);
    int found = -1;
    for (int i = 0; i < e.cap.count; i++)
        if (e.cap.e[i].is_dgram) { found = i; break; }
    struct cap_entry first = found >= 0 ? e.cap.e[found] : e.cap.e[0];
    pthread_mutex_unlock(&e.cap.mu);
    CHECK(found >= 0, "tidak ada entri dgram di tangkapan");
    if (found >= 0) {
        CHECK(strstr(first.qname, ".d0.") != NULL, "query datagram tanpa label .d0.: %s", first.qname);
        CHECK(first.pkt_len >= DNSTT_DGRAM_HDR_LEN, "fragmen terlalu pendek: %zu", first.pkt_len);
        uint8_t key[32];
        CHECK(dnstt_session_dgram_key(e.sess, key) == 0, "kunci sesi tidak bisa dibaca");
        dnstt_dgram_cipher *dec = dnstt_dgram_cipher_new(key, 0);
        uint8_t pt[256]; uint32_t did; uint8_t fi, ft; uint8_t pip[4]; uint16_t pp, ap;
        long dl = dnstt_dgram_decrypt(dec, first.pkt, first.pkt_len, &did, &fi, &ft, pip, &pp, &ap, pt, sizeof pt);
        CHECK(dl == (long)strlen(p1), "dekripsi fragmen pertama -> %ld", dl);
        CHECK(dl == (long)strlen(p1) && memcmp(pt, p1, strlen(p1)) == 0, "isi fragmen pertama salah");
        CHECK(fi == 0 && ft == 1, "fragmen pertama harus 0/1, dapat %u/%u", fi, ft);
        CHECK(memcmp(pip, dst1, 4) == 0 && pp == 53 && ap == 40001, "peer fragmen pertama salah");
        CHECK(did != 0, "dgram_id 0 dipakai datagram data (0 = poll)");
        dnstt_dgram_cipher_free(dec);
        /* Query KCP yang tertangkap sejauh ini tidak boleh bermarker. */
        pthread_mutex_lock(&e.cap.mu);
        int kcp_bad = 0;
        for (int i = 0; i < e.cap.count; i++)
            if (!e.cap.e[i].is_dgram && strstr(e.cap.e[i].qname, ".d0.") != NULL) kcp_bad++;
        pthread_mutex_unlock(&e.cap.mu);
        CHECK(kcp_bad == 0, "%d query KCP bermarker d0", kcp_bad);
    }
    (void)data_before;
    /* Echo downstream harus sampai ke aplikasi. */
    static uint8_t back[8192];
    size_t back_len = 0;
    CHECK(fake_app_wait_out(&e.app, back, sizeof back, &back_len, 5000), "echo datagram pertama tidak sampai ke aplikasi");
    if (back_len >= 6) {
        uint8_t bip[4]; uint16_t bport; const uint8_t *bpl; size_t bplen;
        CHECK(dnstt_udp_app_parse(back, back_len, bip, &bport, &bpl, &bplen) == 0, "parse balasan aplikasi");
        CHECK(memcmp(bip, dst1, 4) == 0 && bport == 53 && bplen == strlen(p1) && memcmp(bpl, p1, bplen) == 0,
              "balasan aplikasi salah (src/isi)");
    }
    SECTION_END("(first)+(a) datagram pertama + marker d0");
    if (fails) { printf("TES DGRAM CLIENT: %d GAGAL (berhenti awal)\n", fails); fflush(stdout); _exit(1); }

    /* ---------- (d-lanjutan) poll muncul sesudah peer live ---------- */
    SECTION_START();
    printf("== (d-lanjutan) poll sesudah peer live ==\n");
    int polls_before = cap_count_polls(&e.cap);
    CHECK(wait_polls(&e.cap, polls_before, 1, 3000), "tidak ada poll datagram dalam 3 detik sesudah peer live");
    SECTION_END("(d-lanjutan) poll sesudah peer live");

    /* ---------- (a2) QUIC 1350 byte @ MTU TXT ---------- */
    SECTION_START();
    printf("== (a2) QUIC 1350 byte @ MTU TXT ==\n");
    static uint8_t quic[1350], quic_dg[6 + 1350];
    for (size_t i = 0; i < sizeof quic; i++) quic[i] = (uint8_t)(i * 7 + 1);
    uint8_t qdst[4] = { 1, 1, 1, 1 };
    long qn = dnstt_udp_app_build(qdst, 443, quic, sizeof quic, quic_dg, sizeof quic_dg);
    CHECK(qn == (long)(6 + sizeof quic), "app build QUIC 1350");
    int qbase_idx = cap_count(&e.cap);
    int qbase_data = cap_count_data_frags(&e.cap);
    fake_app_inject(&e.app, quic_dg, (size_t)qn);
    /* Anggaran TXT: MTU sesi 134 -> 99 byte/fragmen -> 14 fragmen. */
    CHECK(wait_data_frags(&e.cap, qbase_data, 14, 8000), "fragmen QUIC 1350 tidak lengkap (dapat %d, harap 14)",
          cap_count_data_frags(&e.cap) - qbase_data);
    uint32_t qids[8]; int qcounts[8];
    int nq = tally_new_frags(&e.cap, qbase_idx, qids, qcounts, 8);
    CHECK(nq == 1, "datagram QUIC terpecah jadi %d id (harap 1)", nq);
    int qfrags = nq == 1 ? qcounts[0] : -1;
    printf("1350 byte @MTU TXT (anggaran 99 B/fragmen): %d fragmen uplink\n", qfrags);
    CHECK(qfrags == 14, "jumlah fragmen uplink QUIC = %d (harap 14)", qfrags);
    uint8_t key[32];
    CHECK(dnstt_session_dgram_key(e.sess, key) == 0, "kunci sesi tidak bisa dibaca (a2)");
    static uint8_t reasm[DNSTT_DGRAM_MAX_PLAINTEXT];
    size_t rlen = 0;
    if (nq == 1) {
        CHECK(reassemble_captured(&e.cap, qbase_idx, qids[0], key, reasm, sizeof reasm, &rlen) == 0,
              "reassembly fragmen QUIC gagal");
        CHECK(rlen == sizeof quic && memcmp(reasm, quic, sizeof quic) == 0,
              "isi reassembly QUIC salah (len %zu)", rlen);
    }
    /* Echo downstream 1350 byte (8 fragmen @180 B) harus sampai utuh. */
    CHECK(expect_app_echo(&e.app, qdst, 443, quic, sizeof quic, 8000),
          "echo downstream QUIC 1350 tidak sampai utuh ke aplikasi");
    printf("1350 byte @MTU TXT: 8 fragmen downlink (anggaran 180 B/fragmen), echo utuh: OK\n");
    SECTION_END("(a2) QUIC 1350 byte @ MTU TXT");

    /* ---------- (b) routing: id tak dikenal + hold-back ---------- */
    SECTION_START();
    printf("== (b) routing ID DNS + hold-back ==\n");
    /* (b1) Respons ber-id tak dikenal (0x7777) berisi fragmen datagram
     * valid -> TIDAK boleh sampai ke aplikasi (jalur KCP menolaknya). */
    drain_app_out(&e.app);
    pthread_mutex_lock(&e.cap.mu);
    int last_dg = -1;
    for (int i = e.cap.count - 1; i >= 0; i--)
        if (e.cap.e[i].is_dgram && e.cap.e[i].wire_len > 0) { last_dg = i; break; }
    struct cap_entry ref;
    int have_ref = last_dg >= 0;
    if (have_ref) ref = e.cap.e[last_dg];
    pthread_mutex_unlock(&e.cap.mu);
    CHECK(have_ref, "tidak ada query d0 tersimpan untuk tes id tak dikenal");
    if (have_ref) {
        dnstt_query_info qi;
        CHECK(dnstt_server_parse_query(ref.wire, ref.wire_len, DOMAIN, 1232, 0, &qi) == 0,
              "parse ulang query referensi gagal");
        qi.id = 0x7777;
        static uint8_t framed_bad[8192];
        uint8_t fake_ip[4] = { 9, 9, 9, 9 };
        const char *fake_pl = "tidak-boleh-sampai";
        long fl = srv_build_downstream(&e, (const uint8_t *)fake_pl, strlen(fake_pl), 0x9999,
                                       fake_ip, 9999, 40001, framed_bad, sizeof framed_bad);
        CHECK(fl > 0, "bangun downstream palsu gagal");
        if (fl > 0) srv_answer(&e, &qi, framed_bad, (size_t)fl);
        uint8_t tmp[8192]; size_t tl = 0;
        CHECK(!fake_app_wait_out(&e.app, tmp, sizeof tmp, &tl, 700),
              "respons id tak dikenal SAMPAI ke aplikasi (routing bocor!)");
    }
    /* (b2) Fragmen terpotong antar response (hold-back): server
     * menahan echo, mengirim 10 byte dulu (potong di tengah fragmen),
     * sisanya pada poll berikut. Client harus tetap menyusun utuh. */
    env_mode_set(&e, SRV_SPLIT);
    pthread_mutex_lock(&e.mode_mu);
    e.split_at = 10;
    pthread_mutex_unlock(&e.mode_mu);
    static uint8_t dg2[6 + 32];
    uint8_t dst2[4] = { 8, 8, 4, 4 };
    const char *p2 = "hold-back-tengah-fragmen-123456";
    long n2 = dnstt_udp_app_build(dst2, 53, (const uint8_t *)p2, strlen(p2), dg2, sizeof dg2);
    CHECK(n2 > 0, "app build datagram hold-back");
    fake_app_inject(&e.app, dg2, (size_t)n2);
    CHECK(expect_app_echo(&e.app, dst2, 53, (const uint8_t *)p2, strlen(p2), 8000),
          "echo hold-back (fragmen terpotong) tidak sampai utuh");
    env_mode_set(&e, SRV_ECHO);
    pthread_mutex_lock(&e.mode_mu);
    e.pend_active = 0;
    pthread_mutex_unlock(&e.mode_mu);
    /* (b3) TCP sesudah respons datagram tetap jalan (KCP tidak rusak). */
    {
        dnstt_enet_stream *st = dnstt_enet_open_stream(e.enet);
        CHECK(st != NULL, "buka stream TCP sesudah respons datagram gagal");
        if (st) {
            const char *m = "tcp-sesudah-dgram";
            CHECK(dnstt_enet_write(st, (const uint8_t *)m, strlen(m)) == 0, "tulis TCP sesudah dgram gagal");
            uint8_t tb[256];
            long tr = dnstt_enet_read_some_timeout(st, tb, sizeof tb, 5000);
            CHECK(tr == (long)strlen(m) && memcmp(tb, m, strlen(m)) == 0,
                  "echo TCP sesudah dgram salah (dapat %ld)", tr);
            dnstt_enet_close_stream(st);
        }
    }
    CHECK(fakeq_count(&e.app.out) == 0, "antrean balasan aplikasi tidak kosong (%d sisa)",
          fakeq_count(&e.app.out));
    SECTION_END("(b) routing ID DNS + hold-back");

    /* ---------- (c) respons hilang -> datagram berikut tetap jalan ---------- */
    SECTION_START();
    printf("== (c) respons hilang ==\n");
    env_mode_set(&e, SRV_SWALLOW);
    drain_app_out(&e.app);
    static uint8_t dgA[6 + 16], dgB[6 + 16];
    uint8_t dstA[4] = { 8, 8, 8, 8 };
    long nA = dnstt_udp_app_build(dstA, 53, (const uint8_t *)"datagram-hilang-A", 16, dgA, sizeof dgA);
    long nB = dnstt_udp_app_build(dstA, 53, (const uint8_t *)"datagram-hilang-B", 16, dgB, sizeof dgB);
    int cbase = cap_count_data_frags(&e.cap);
    fake_app_inject(&e.app, dgA, (size_t)nA);
    CHECK(wait_data_frags(&e.cap, cbase, 1, 5000), "datagram A (respons hilang) tidak terkirim");
    msleep(500); /* jawaban A memang tidak datang */
    fake_app_inject(&e.app, dgB, (size_t)nB);
    CHECK(wait_data_frags(&e.cap, cbase, 2, 5000), "datagram B sesudah respons hilang tidak jalan (macet!)");
    env_mode_set(&e, SRV_ECHO);
    /* Sesi tidak macet: datagram C sesudahnya dapat echo. */
    static uint8_t dgC[6 + 16];
    long nC = dnstt_udp_app_build(dstA, 53, (const uint8_t *)"datagram-pulih-C!", 16, dgC, sizeof dgC);
    fake_app_inject(&e.app, dgC, (size_t)nC);
    CHECK(expect_app_echo(&e.app, dstA, 53, (const uint8_t *)"datagram-pulih-C!", 16, 8000),
          "datagram C sesudah kehilangan respons tidak dapat echo");
    SECTION_END("(c) respons hilang");

    /* ---------- (e) oversize dibuang utuh ---------- */
    SECTION_START();
    printf("== (e) oversize dibuang ==\n");
    static uint8_t big_pay[16385], big_dg[6 + 16385];
    for (size_t i = 0; i < sizeof big_pay; i++) big_pay[i] = (uint8_t)i;
    /* Bangun manual (bukan dnstt_udp_app_build: build itu menolak
     * payload > 16384 duluan) — pompa yang harus membuangnya. */
    memcpy(big_dg, dstA, 4); big_dg[4] = 0; big_dg[5] = 53;
    memcpy(big_dg + 6, big_pay, sizeof big_pay);
    int ebase = cap_count_data_frags(&e.cap);
    fake_app_inject(&e.app, big_dg, sizeof big_dg);
    msleep(700);
    CHECK(cap_count_data_frags(&e.cap) == ebase, "datagram oversize 16385 byte TERKIRIM (%d fragmen baru)",
          cap_count_data_frags(&e.cap) - ebase);
    /* 16384 byte @MTU TXT = 166 fragmen > cap in-flight 128 -> headroom
     * membuang utuh (bukan sebagian). */
    static uint8_t max_pay[16384], max_dg[6 + 16384];
    for (size_t i = 0; i < sizeof max_pay; i++) max_pay[i] = (uint8_t)(i * 3);
    long nm = dnstt_udp_app_build(dstA, 53, max_pay, sizeof max_pay, max_dg, sizeof max_dg);
    CHECK(nm > 0, "app build 16384");
    fake_app_inject(&e.app, max_dg, (size_t)nm);
    msleep(900); /* burst wait 200 ms + margin */
    CHECK(cap_count_data_frags(&e.cap) == ebase,
          "datagram 16384 byte (166 fragmen > cap 128) terkirim sebagian (%d fragmen baru)",
          cap_count_data_frags(&e.cap) - ebase);
    printf("batas burst: datagram >128 fragmen tidak pernah terkirim (16384 B @MTU TXT = 166 fragmen -> dibuang utuh)\n");
    SECTION_END("(e) oversize dibuang");

    /* ---------- (burst)+(headroom) ---------- */
    SECTION_START();
    printf("== (burst)+(headroom) serentak + buang utuh ==\n");
    /* Jawaban segar dulu supaya stale-reset in-flight (2 dtk) tidak
     * menyela di tengah banjir. */
    {
        static uint8_t dgF[6 + 8];
        long nf = dnstt_udp_app_build(dstA, 53, (const uint8_t *)"segar!", 6, dgF, sizeof dgF);
        fake_app_inject(&e.app, dgF, (size_t)nf);
        CHECK(expect_app_echo(&e.app, dstA, 53, (const uint8_t *)"segar!", 6, 8000),
              "echo penyegar sebelum banjir gagal");
    }
    env_mode_set(&e, SRV_SWALLOW); /* mock TIDAK menjawab */
    int hbase_idx = cap_count(&e.cap);
    int hbase_data = cap_count_data_frags(&e.cap);
    static uint8_t flood_dg[6 + 1350];
    for (int k = 0; k < 12; k++) {
        long fl = dnstt_udp_app_build(qdst, 443, quic, sizeof quic, flood_dg, sizeof flood_dg);
        fake_app_inject(&e.app, flood_dg, (size_t)fl);
    }
    msleep(2500); /* pompa: 9 datagram cepat + sisanya tunggu headroom 200 ms lalu dibuang */
    int hdelta = cap_count_data_frags(&e.cap) - hbase_data;
    printf("banjir 12x1350 byte tanpa jawaban: %d fragmen data terkirim (harap kelipatan 14, < 168, <= 128)\n", hdelta);
    CHECK(hdelta > 0, "banjir tanpa jawaban: tidak ada fragmen terkirim sama sekali");
    CHECK(hdelta % 14 == 0, "fragmen banjir = %d, BUKAN kelipatan 14 (ada datagram setengah terkirim!)", hdelta);
    CHECK(hdelta < 168, "fragmen banjir = %d, tidak ada yang dibuang (cap tidak bekerja?)", hdelta);
    CHECK(hdelta <= 128, "fragmen banjir = %d > cap in-flight 128", hdelta);
    /* Per datagram: jumlah fragmen selalu 14 atau 0 (tidak pernah 1..13). */
    uint32_t hids[32]; int hcounts[32];
    int nh = tally_new_frags(&e.cap, hbase_idx, hids, hcounts, 32);
    int partial = 0;
    for (int i = 0; i < nh; i++) if (hcounts[i] != 14) partial++;
    CHECK(partial == 0, "%d datagram banjir terkirim sebagian", partial);
    CHECK(nh < 12, "semua 12 datagram banjir terkirim (harap sebagian dibuang utuh)");
    env_mode_set(&e, SRV_ECHO);
    msleep(2500); /* stale-reset: in-flight kembali 0 */
    SECTION_END("(burst)+(headroom) serentak + buang utuh");

    /* ---------- (f) datagram + TCP bersamaan ---------- */
    SECTION_START();
    printf("== (f) datagram + TCP bersamaan ==\n");
    {
        dnstt_enet_stream *st = dnstt_enet_open_stream(e.enet);
        CHECK(st != NULL, "buka stream TCP (f) gagal");
        if (st) {
            const char *m = "tcp-bersamaan-dgram";
            CHECK(dnstt_enet_write(st, (const uint8_t *)m, strlen(m)) == 0, "tulis TCP (f) gagal");
            static uint8_t dgF2[6 + 24];
            uint8_t dstF[4] = { 8, 8, 8, 8 };
            long nf2 = dnstt_udp_app_build(dstF, 53, (const uint8_t *)"dgram-bersamaan-tcp", 19, dgF2, sizeof dgF2);
            fake_app_inject(&e.app, dgF2, (size_t)nf2);
            uint8_t tb[256];
            long tr = dnstt_enet_read_some_timeout(st, tb, sizeof tb, 8000);
            CHECK(tr == (long)strlen(m) && memcmp(tb, m, strlen(m)) == 0,
                  "echo TCP bersamaan salah (dapat %ld)", tr);
            CHECK(expect_app_echo(&e.app, dstF, 53, (const uint8_t *)"dgram-bersamaan-tcp", 19, 8000),
                  "echo datagram bersamaan TCP tidak sampai");
            dnstt_enet_close_stream(st);
        }
    }
    SECTION_END("(f) datagram + TCP bersamaan");

    /* ---------- (g) jemput instan sesudah respons berisi data ---------- */
    SECTION_START();
    printf("== (g) jemput instan sesudah respons berisi data ==\n");
    /* Tunggu satu poll timer dulu supaya poll timer berikutnya ~500 ms
     * lagi — poll yang datang < 100 ms sesudah echo PASTI poll instan,
     * bukan kebetulan timer. */
    int gmark = cap_count_polls(&e.cap);
    CHECK(wait_polls(&e.cap, gmark, 1, 3000), "tidak ada poll timer penanda (g)");
    int gbase = cap_count_polls(&e.cap);
    static uint8_t dgG[6 + 24];
    uint8_t dstG[4] = { 8, 8, 8, 8 };
    const char *pG = "jemput-instan-1234567890";
    long nG = dnstt_udp_app_build(dstG, 53, (const uint8_t *)pG, strlen(pG), dgG, sizeof dgG);
    CHECK(nG > 0, "app build (g)");
    fake_app_inject(&e.app, dgG, (size_t)nG);
    long t_echo = -1;
    {
        uint8_t back[8192]; size_t bl = 0;
        if (fake_app_wait_out(&e.app, back, sizeof back, &bl, 8000)) {
            t_echo = now_mono_ms();
            uint8_t bip[4]; uint16_t bport; const uint8_t *bpl; size_t bplen;
            CHECK(dnstt_udp_app_parse(back, bl, bip, &bport, &bpl, &bplen) == 0 &&
                  memcmp(bip, dstG, 4) == 0 && bport == 53 && bplen == strlen(pG) &&
                  memcmp(bpl, pG, bplen) == 0, "echo (g) salah");
        } else {
            CHECK(0, "echo (g) tidak sampai");
        }
    }
    long t_poll = -1;
    for (int t = 0; t < 3000 && t_poll < 0; t += 5) {
        if (cap_count_polls(&e.cap) > gbase) t_poll = now_mono_ms();
        else msleep(5);
    }
    CHECK(t_poll >= 0, "tidak ada poll sesudah echo (g)");
    if (t_poll >= 0 && t_echo >= 0) {
        long gap = t_poll - t_echo;
        printf("jemput instan: echo -> poll berikutnya %ld ms (target mekanisme 0-5 ms, batas tes 100 ms)\n", gap);
        CHECK(gap < 100, "poll instan lambat: %ld ms (harap < 100 ms)", gap);
    }
    SECTION_END("(g) jemput instan");

    /* ---------- (g2) fragmen belum lengkap memicu jemput instan ---------- */
    SECTION_START();
    printf("== (g2) fragmen belum lengkap memicu jemput instan ==\n");
    /* Downstream 300 byte = 2 fragmen (budget TXT 180). Server SPLIT
     * mengirim fragmen pertama saja (unit framed utuh 2+215 byte);
     * sisanya baru dikirim pada query berikut. Tanpa jemput instan
     * pada fragmen belum lengkap, sisa itu menunggu timer poll
     * (~500 ms dari poll penanda); dengan jemput, poll instan
     * mengambilnya segera dan echo lengkap jauh di bawah 500 ms. */
    int g2mark = cap_count_polls(&e.cap);
    CHECK(wait_polls(&e.cap, g2mark, 1, 3000), "tidak ada poll timer penanda (g2)");
    drain_app_out(&e.app);
    env_mode_set(&e, SRV_SPLIT);
    pthread_mutex_lock(&e.mode_mu);
    e.split_at = 2 + DNSTT_DGRAM_HDR_LEN + 180 + DNSTT_DGRAM_TAG_LEN;
    pthread_mutex_unlock(&e.mode_mu);
    static uint8_t payG2[300], dgG2[6 + 300];
    for (size_t i = 0; i < sizeof payG2; i++) payG2[i] = (uint8_t)(i * 7 + 3);
    long nG2 = dnstt_udp_app_build(dstG, 53, payG2, sizeof payG2, dgG2, sizeof dgG2);
    CHECK(nG2 > 0, "app build (g2)");
    long t_g2 = now_mono_ms();
    fake_app_inject(&e.app, dgG2, (size_t)nG2);
    int g2_ok = expect_app_echo(&e.app, dstG, 53, payG2, sizeof payG2, 8000);
    long g2_gap = now_mono_ms() - t_g2;
    CHECK(g2_ok, "echo (g2) fragmen belum lengkap tidak sampai utuh");
    printf("fragmen belum lengkap: echo lengkap dalam %ld ms (batas tes 400 ms, timer poll 500 ms)\n", g2_gap);
    CHECK(g2_gap < 400, "jemput fragmen belum lengkap lambat: %ld ms (harap < 400 ms)", g2_gap);
    env_mode_set(&e, SRV_ECHO);
    pthread_mutex_lock(&e.mode_mu);
    e.pend_active = 0;
    pthread_mutex_unlock(&e.mode_mu);
    SECTION_END("(g2) fragmen belum lengkap memicu jemput instan");

    /* ---------- (h) respons kosong tidak memicu poll instan ---------- */
    SECTION_START();
    printf("== (h) respons kosong tidak memicu poll instan ==\n");
    /* Peer sudah live; server menjawab tiap poll timer dengan respons
     * kosong. Dalam 1200 ms, poll timer ~8x (cadence 150 ms untuk
     * semua peer live sejak jitter fix 2026-12-15); bila respons
     * kosong ikut memicu poll instan, jumlahnya membeludak jauh
     * di atas cadence timer. */
    int h0 = cap_count_polls(&e.cap);
    msleep(1200);
    int hdelta_p = cap_count_polls(&e.cap) - h0;
    printf("respons kosong 1200 ms: %d poll (harap ~8, batas 12)\n", hdelta_p);
    CHECK(hdelta_p >= 1, "tidak ada poll timer sama sekali (h)");
    CHECK(hdelta_p <= 12, "poll membeludak sesudah respons kosong: %d dalam 1200 ms", hdelta_p);
    SECTION_END("(h) respons kosong tidak memicu poll instan");

    /* ---------- (a2b) QUIC 1350 byte @ MTU 80 (mode A) ---------- */
    SECTION_START();
    printf("== (a2b) QUIC 1350 byte @ MTU 80 ==\n");
    static struct env e80;
    if (env_setup(&e80, 80) != 0) {
        printf("GAGAL setup sesi MTU 80\n");
        fails++;
    } else {
        CHECK(dnstt_session_dgram_ready(e80.sess) == 1, "jalur datagram MTU 80 tidak ready");
        dnstt_dgram_app_io io80 = { &e80.app, fake_app_recv, fake_app_send, fake_app_close, fake_app_wake };
        CHECK(dnstt_session_start_dgram_pump(e80.sess, &io80) == 0, "pompa MTU 80 gagal dinyalakan");
        int b80_idx = cap_count(&e80.cap);
        int b80_data = cap_count_data_frags(&e80.cap);
        fake_app_inject(&e80.app, quic_dg, (size_t)qn);
        /* Anggaran MTU 80: 45 byte/fragmen -> 30 fragmen. */
        CHECK(wait_data_frags(&e80.cap, b80_data, 30, 10000),
              "fragmen QUIC 1350 @MTU 80 tidak lengkap (dapat %d, harap 30)",
              cap_count_data_frags(&e80.cap) - b80_data);
        uint32_t ids80[8]; int counts80[8];
        int n80 = tally_new_frags(&e80.cap, b80_idx, ids80, counts80, 8);
        CHECK(n80 == 1, "datagram QUIC @MTU 80 terpecah jadi %d id (harap 1)", n80);
        int f80 = n80 == 1 ? counts80[0] : -1;
        printf("1350 byte @MTU 80 (anggaran 45 B/fragmen): %d fragmen uplink\n", f80);
        CHECK(f80 == 30, "jumlah fragmen uplink QUIC @MTU 80 = %d (harap 30)", f80);
        uint8_t key80[32];
        CHECK(dnstt_session_dgram_key(e80.sess, key80) == 0, "kunci sesi MTU 80 tidak bisa dibaca");
        static uint8_t reasm80[DNSTT_DGRAM_MAX_PLAINTEXT];
        size_t r80 = 0;
        if (n80 == 1) {
            CHECK(reassemble_captured(&e80.cap, b80_idx, ids80[0], key80, reasm80, sizeof reasm80, &r80) == 0,
                  "reassembly fragmen QUIC @MTU 80 gagal");
            CHECK(r80 == sizeof quic && memcmp(reasm80, quic, sizeof quic) == 0,
                  "isi reassembly QUIC @MTU 80 salah (len %zu)", r80);
        }
        CHECK(expect_app_echo(&e80.app, qdst, 443, quic, sizeof quic, 10000),
              "echo downstream QUIC 1350 @MTU 80 tidak sampai utuh");
        /* Datagram 12000 byte @MTU 80 = 267 fragmen > 255 -> dibuang utuh. */
        static uint8_t pay12k[12000], dg12k[6 + 12000];
        for (size_t i = 0; i < sizeof pay12k; i++) pay12k[i] = (uint8_t)(i * 5 + 2);
        long n12 = dnstt_udp_app_build(dstA, 53, pay12k, sizeof pay12k, dg12k, sizeof dg12k);
        CHECK(n12 > 0, "app build 12000 byte");
        int base12 = cap_count_data_frags(&e80.cap);
        fake_app_inject(&e80.app, dg12k, (size_t)n12);
        msleep(900);
        CHECK(cap_count_data_frags(&e80.cap) == base12,
              "datagram 12000 byte @MTU 80 (267 fragmen > 255) TERKIRIM (%d fragmen baru)",
              cap_count_data_frags(&e80.cap) - base12);
        printf("batas fragmentasi: 12000 B @MTU 80 = 267 fragmen > 255 -> dibuang utuh\n");
        dnstt_session_free(e80.sess);
    }
    SECTION_END("(a2b) QUIC 1350 byte @ MTU 80");

    /* ---------- (router) tahap 2 semua-UDP + fallback per-tujuan ---------- */
    SECTION_START();
    printf("== (router) tahap 2 semua-UDP + fallback per-tujuan ==\n");
    /* Pasangan enet dalam memori (socketpair AF_UNIX — sandbox hanya
     * memblokir UDP, bukan soket lokal): sisi client dipasang ke sesi
     * sebagai stream relay, sisi server dibaca tes langsung. Tanpa
     * magic: attach tidak mengirim magic (main.c yang menulisnya
     * sebelum attach); pasangan ini menggantikan "stream sudah jadi".
     * Sesi pasangan sengaja TIDAK di-free (enet mensyaratkan transport
     * dimatikan dulu sebelum free; proses tes keluar via _exit). */
    dnstt_enet_session *rcs = NULL, *rss = NULL;
    dnstt_enet_stream *rst = NULL, *sst = NULL;
    {
        uint8_t psk[32]; memset(psk, 0x5A, sizeof psk);
        rss = dnstt_enet_new(0xABCD1234, 200, 1, pair_out_s, NULL);
        rcs = dnstt_enet_new(0xABCD1234, 200, 0, pair_out_c, NULL);
        g_pair_s = rss; g_pair_c = rcs;
        CHECK(rcs != NULL && rss != NULL, "sesi enet pasangan gagal dibuat");
        pthread_t pth;
        pthread_create(&pth, NULL, pair_srv_main, NULL);
        CHECK(dnstt_enet_handshake(rcs, psk, dnstt_now_ms() + 30000, NULL) == 0,
              "handshake enet pasangan gagal");
        pthread_join(pth, NULL);
        rst = dnstt_enet_open_stream(rcs);
        CHECK(rst != NULL, "buka stream relay pasangan gagal");
        sst = dnstt_enet_accept_stream(rss);
        CHECK(sst != NULL, "accept stream relay pasangan gagal");
    }
    CHECK(dnstt_session_attach_relay_stream(e.sess, rst) == 0, "attach relay gagal");
    CHECK(dnstt_session_attach_relay_stream(e.sess, rst) != 0, "attach relay kedua lolos (harus ditolak)");
    CHECK(dnstt_session_relay_alive(e.sess) == 1, "relay tidak alive sesudah attach");
    /* (i) port 53 -> kueri datagram (.d0.), echo sampai */
    int rbase_data = cap_count_data_frags(&e.cap);
    static uint8_t dgR1[6 + 16];
    uint8_t rdst[4] = { 8, 8, 8, 8 };
    long nR1 = dnstt_udp_app_build(rdst, 53, (const uint8_t *)"router-dns-53", 13, dgR1, sizeof dgR1);
    fake_app_inject(&e.app, dgR1, (size_t)nR1);
    CHECK(wait_data_frags(&e.cap, rbase_data, 1, 5000), "datagram port 53 tidak jadi kueri datagram");
    CHECK(expect_app_echo(&e.app, rdst, 53, (const uint8_t *)"router-dns-53", 13, 5000), "echo port 53 (router) tidak sampai");
    /* (ii) port 443 -> kueri datagram, echo sampai. Tujuan segar
     * 1.0.0.1: 1.1.1.1:443 sudah dipakai banjir headroom tanpa
     * balasan di bagian sebelumnya, jadi fallback per-tujuan
     * memang berhak menghukumnya begitu relay terpasang. */
    static uint8_t dgR2[6 + 16];
    uint8_t rdst2[4] = { 1, 0, 0, 1 };
    long nR2 = dnstt_udp_app_build(rdst2, 443, (const uint8_t *)"router-quic-443", 15, dgR2, sizeof dgR2);
    fake_app_inject(&e.app, dgR2, (size_t)nR2);
    CHECK(wait_data_frags(&e.cap, rbase_data, 2, 5000), "datagram port 443 tidak jadi kueri datagram");
    CHECK(expect_app_echo(&e.app, rdst2, 443, (const uint8_t *)"router-quic-443", 15, 5000), "echo port 443 (router) tidak sampai");
    /* (ii-b) port 3478 (STUN/TURN) -> kueri datagram, echo sampai */
    static uint8_t dgR2b[6 + 32];
    uint8_t rdst2b[4] = { 9, 9, 9, 9 };
    long nR2b = dnstt_udp_app_build(rdst2b, 3478, (const uint8_t *)"router-turn-3478", 16, dgR2b, sizeof dgR2b);
    fake_app_inject(&e.app, dgR2b, (size_t)nR2b);
    CHECK(wait_data_frags(&e.cap, rbase_data, 3, 5000), "datagram port 3478 tidak jadi kueri datagram");
    CHECK(expect_app_echo(&e.app, rdst2b, 3478, (const uint8_t *)"router-turn-3478", 16, 5000), "echo port 3478 (router) tidak sampai");
    /* (ii-c) port 5349 (TURNS) -> kueri datagram, echo sampai */
    static uint8_t dgR2c[6 + 32];
    uint8_t rdst2c[4] = { 9, 9, 9, 10 };
    long nR2c = dnstt_udp_app_build(rdst2c, 5349, (const uint8_t *)"router-turns-5349", 17, dgR2c, sizeof dgR2c);
    fake_app_inject(&e.app, dgR2c, (size_t)nR2c);
    CHECK(wait_data_frags(&e.cap, rbase_data, 4, 5000), "datagram port 5349 tidak jadi kueri datagram");
    CHECK(expect_app_echo(&e.app, rdst2c, 5349, (const uint8_t *)"router-turns-5349", 17, 5000), "echo port 5349 (router) tidak sampai");
    /* Counter kelas khusus + cadangan headroom + laporan ke server
     * (2026-12-12): 2 datagram kelas diterima, 0 gugur; batas burst
     * biasa = cap-cadangan, prioritas = cap penuh; laporan counter
     * terkirim sebagai datagram khusus 0.0.0.0:0 (interval tes
     * dipercepat lewat -DDNSTT_DGRAM_COUNTER_MS di Makefile) dan
     * TIDAK mengubah hitungan sesudahnya (hanya kirim bila berubah,
     * jadi baseline fragmen bagian berikut aman). */
    {
        uint64_t crx = 0, cburst = 0, cnot = 0;
        CHECK(dnstt_session_dgram_cls_stats(e.sess, &crx, &cburst, &cnot) == 0,
              "counter kelas khusus tidak bisa dibaca");
        CHECK(crx >= 2 && cburst == 0 && cnot == 0,
              "counter kelas salah: terima %llu gugur %llu belum-siap %llu",
              (unsigned long long)crx, (unsigned long long)cburst,
              (unsigned long long)cnot);
        CHECK(dnstt_dgram_burst_limit(128, 0) == 112 &&
              dnstt_dgram_burst_limit(128, 1) == 128 &&
              dnstt_dgram_burst_limit(64, 0) == 48 &&
              dnstt_dgram_burst_limit(16, 0) == 12 &&
              dnstt_dgram_burst_limit(16, 1) == 16,
              "batas burst cadangan headroom salah");
        uint8_t ckey[32];
        CHECK(dnstt_session_dgram_key(e.sess, ckey) == 0, "kunci sesi (counter)");
        int found_report = 0;
        for (int t = 0; t < 10000 && !found_report; t += 100) {
            pthread_mutex_lock(&e.cap.mu);
            int cnt = e.cap.count;
            pthread_mutex_unlock(&e.cap.mu);
            dnstt_dgram_cipher *dec = dnstt_dgram_cipher_new(ckey, 0);
            for (int i = 0; i < cnt && !found_report; i++) {
                pthread_mutex_lock(&e.cap.mu);
                struct cap_entry ce = e.cap.e[i];
                pthread_mutex_unlock(&e.cap.mu);
                if (!ce.is_dgram || ce.pkt_len == 0) continue;
                uint8_t pt[256]; uint32_t did; uint8_t fi, ft;
                uint8_t pip[4]; uint16_t pp, ap;
                long dl = dnstt_dgram_decrypt(dec, ce.pkt, ce.pkt_len,
                                              &did, &fi, &ft, pip, &pp, &ap,
                                              pt, sizeof pt);
                if (dl == DNSTT_DGRAM_COUNTER_LEN && pp == 0 &&
                    pip[0] == 0 && pip[1] == 0 && pip[2] == 0 && pip[3] == 0 &&
                    pt[0] == DNSTT_DGRAM_COUNTER_MAGIC0 &&
                    pt[1] == DNSTT_DGRAM_COUNTER_MAGIC1 &&
                    pt[2] == DNSTT_DGRAM_COUNTER_MAGIC2 &&
                    pt[3] == DNSTT_DGRAM_COUNTER_MAGIC3) {
                    uint64_t v0 = 0;
                    for (int j = 0; j < 8; j++) v0 = (v0 << 8) | pt[4 + j];
                    if (v0 >= 2) found_report = 1;
                }
            }
            dnstt_dgram_cipher_free(dec);
            if (!found_report) msleep(100);
        }
        CHECK(found_report, "laporan counter kelas khusus tidak terkirim ke server");
        printf("counter kelas khusus + cadangan headroom + laporan server: OK\n");
    }
    /* (iii) port acak 51820 -> kueri datagram (tahap 2), echo sampai,
     * TIDAK ada frame relay */
    int rbase2 = cap_count_data_frags(&e.cap);
    static uint8_t dgR3[6 + 16];
    uint8_t rdst3[4] = { 45, 33, 32, 156 };
    const char *pR3 = "game-51820";
    long nR3 = dnstt_udp_app_build(rdst3, 51820, (const uint8_t *)pR3, strlen(pR3), dgR3, sizeof dgR3);
    fake_app_inject(&e.app, dgR3, (size_t)nR3);
    CHECK(wait_data_frags(&e.cap, rbase2, 1, 5000), "datagram port 51820 tidak jadi kueri datagram");
    CHECK(expect_app_echo(&e.app, rdst3, 51820, (const uint8_t *)pR3, strlen(pR3), 5000),
          "echo port 51820 tidak sampai");
    {
        uint8_t tmp8[8];
        CHECK(stream_read_full_timeout(sst, tmp8, 8, 300) != 0,
              "datagram port 51820 JUGA masuk frame relay");
    }
    /* (iii-b) port acak lain 12345 -> datagram juga */
    static uint8_t dgR3b[6 + 16];
    long nR3b = dnstt_udp_app_build(rdst3, 12345, (const uint8_t *)"acak-12345", 10, dgR3b, sizeof dgR3b);
    int rbase3b = cap_count_data_frags(&e.cap);
    fake_app_inject(&e.app, dgR3b, (size_t)nR3b);
    CHECK(wait_data_frags(&e.cap, rbase3b, 1, 5000), "datagram port 12345 tidak jadi kueri datagram");
    CHECK(expect_app_echo(&e.app, rdst3, 12345, (const uint8_t *)"acak-12345", 10, 5000),
          "echo port 12345 tidak sampai");
    /* (iii-c) tujuan terblokir dibuang di pompa: private,
     * multicast, port 0 — tanpa kueri datagram, tanpa frame
     * relay, tanpa memicu fallback. */
    {
        uint64_t ev0 = 0, rp0 = 0, bl0 = 0, ev1 = 0, rp1 = 0, bl1 = 0;
        CHECK(dnstt_session_dgram_fb_stats(e.sess, &ev0, &rp0, &bl0) == 0,
              "counter fallback awal tidak bisa dibaca");
        int bbase = cap_count_data_frags(&e.cap);
        uint8_t priv[4] = { 192, 168, 1, 1 };
        uint8_t mcast[4] = { 224, 0, 0, 251 };
        static uint8_t dgB[6 + 16];
        long nB;
        nB = dnstt_udp_app_build(priv, 12345, (const uint8_t *)"privat", 6, dgB, sizeof dgB);
        fake_app_inject(&e.app, dgB, (size_t)nB);
        nB = dnstt_udp_app_build(mcast, 5353, (const uint8_t *)"mdns", 4, dgB, sizeof dgB);
        fake_app_inject(&e.app, dgB, (size_t)nB);
        nB = dnstt_udp_app_build(rdst3, 0, (const uint8_t *)"port-nol", 8, dgB, sizeof dgB);
        fake_app_inject(&e.app, dgB, (size_t)nB);
        msleep(500);
        CHECK(cap_count_data_frags(&e.cap) == bbase,
              "tujuan terblokir jadi kueri datagram (%d fragmen baru)",
              cap_count_data_frags(&e.cap) - bbase);
        uint8_t tmp8[8];
        CHECK(stream_read_full_timeout(sst, tmp8, 8, 300) != 0,
              "tujuan terblokir masuk frame relay (fallback membocorkan blokir)");
        CHECK(dnstt_session_dgram_fb_stats(e.sess, &ev1, &rp1, &bl1) == 0,
              "counter fallback sesudah blokir tidak bisa dibaca");
        CHECK(bl1 >= bl0 + 3 && ev1 == ev0 && rp1 == rp0,
              "counter blokir/fallback salah: blokir %llu->%llu event %llu->%llu relay %llu->%llu",
              (unsigned long long)bl0, (unsigned long long)bl1,
              (unsigned long long)ev0, (unsigned long long)ev1,
              (unsigned long long)rp0, (unsigned long long)rp1);
        printf("tujuan private/multicast/port-0 dibuang tanpa relay: OK\n");
    }
    /* (iv) fallback otomatis per-tujuan: tujuan yang tidak
     * membalas lewat datagram (>=4 paket, >=1 dtk di biner tes;
     * produksi 4 dtk) dialihkan ke relay, tetap relay selama
     * hukuman (3 dtk tes; produksi 60 dtk) walau jalur datagram
     * pulih, lalu masa coba datagram lagi sesudah hukuman. */
    {
        uint8_t fdst[4] = { 45, 33, 32, 158 };
        static uint8_t dgF[6 + 32];
        env_mode_set(&e, SRV_SWALLOW); /* datagram hilang: tanpa balasan */
        int fbase0 = cap_count_data_frags(&e.cap);
        for (int i = 0; i < 4; i++) {
            char pay[16];
            int pl = snprintf(pay, sizeof pay, "fb-gagal-%d", i);
            long nF = dnstt_udp_app_build(fdst, 12345, (const uint8_t *)pay, (size_t)pl, dgF, sizeof dgF);
            fake_app_inject(&e.app, dgF, (size_t)nF);
        }
        CHECK(wait_data_frags(&e.cap, fbase0, 4, 5000),
              "4 datagram awal tujuan fallback tidak terkirim datagram");
        msleep(1200); /* lewati ambang gagal biner tes (1000 ms) */
        long nF5 = dnstt_udp_app_build(fdst, 12345, (const uint8_t *)"fb-ke-relay", 11, dgF, sizeof dgF);
        int fbase5 = cap_count_data_frags(&e.cap);
        fake_app_inject(&e.app, dgF, (size_t)nF5);
        CHECK(fb443_expect_relay_frame(sst, fdst, 12345, (const uint8_t *)"fb-ke-relay", 11, 5000),
              "paket sesudah ambang gagal tidak dialihkan ke relay");
        msleep(300);
        CHECK(cap_count_data_frags(&e.cap) == fbase5,
              "paket fallback JUGA jadi kueri datagram (%d fragmen baru)",
              cap_count_data_frags(&e.cap) - fbase5);
        /* Balasan relay sampai ke aplikasi (dibedakan dari
         * balasan datagram lewat app_port=0 di peta peer). */
        static uint8_t repF[8 + 64];
        long nrepF = dnstt_udp_frame_encode(fdst, 12345, (const uint8_t *)"fb-ke-relay", 11, repF, sizeof repF);
        CHECK(nrepF > 0 && dnstt_enet_write(sst, repF, (size_t)nrepF) == 0,
              "tulis balasan relay fallback gagal");
        CHECK(expect_app_echo(&e.app, fdst, 12345, (const uint8_t *)"fb-ke-relay", 11, 5000),
              "balasan relay fallback tidak sampai ke aplikasi");
        /* Hysteresis: datagram pulih, tapi hukuman belum habis ->
         * paket berikut TETAP relay, tidak bolak-balik. */
        env_mode_set(&e, SRV_ECHO);
        long nF6 = dnstt_udp_app_build(fdst, 12345, (const uint8_t *)"fb-masih-relay", 14, dgF, sizeof dgF);
        int fbase6 = cap_count_data_frags(&e.cap);
        fake_app_inject(&e.app, dgF, (size_t)nF6);
        CHECK(fb443_expect_relay_frame(sst, fdst, 12345, (const uint8_t *)"fb-masih-relay", 14, 5000),
              "paket selama hukuman tidak tetap relay (hysteresis gagal)");
        msleep(300);
        CHECK(cap_count_data_frags(&e.cap) == fbase6,
              "paket selama hukuman jadi kueri datagram");
        nrepF = dnstt_udp_frame_encode(fdst, 12345, (const uint8_t *)"fb-masih-relay", 14, repF, sizeof repF);
        CHECK(nrepF > 0 && dnstt_enet_write(sst, repF, (size_t)nrepF) == 0,
              "tulis balasan relay hysteresis gagal");
        CHECK(expect_app_echo(&e.app, fdst, 12345, (const uint8_t *)"fb-masih-relay", 14, 5000),
              "balasan relay hysteresis tidak sampai");
        /* Sesudah hukuman habis: masa coba datagram lagi. */
        msleep(3400);
        long nF7 = dnstt_udp_app_build(fdst, 12345, (const uint8_t *)"fb-coba-lagi", 12, dgF, sizeof dgF);
        int fbase7 = cap_count_data_frags(&e.cap);
        fake_app_inject(&e.app, dgF, (size_t)nF7);
        CHECK(wait_data_frags(&e.cap, fbase7, 1, 5000),
              "paket sesudah hukuman tidak kembali mencoba datagram");
        CHECK(expect_app_echo(&e.app, fdst, 12345, (const uint8_t *)"fb-coba-lagi", 12, 5000),
              "echo masa coba datagram tidak sampai");
        uint64_t ev = 0, rp = 0, bl = 0;
        CHECK(dnstt_session_dgram_fb_stats(e.sess, &ev, &rp, &bl) == 0 && ev >= 1 && rp >= 2,
              "counter fallback salah: event %llu relay %llu",
              (unsigned long long)ev, (unsigned long long)rp);
        printf("fallback per-tujuan + hysteresis + masa coba: OK\n");
    }
    /* (v) 53 + 51820 bersamaan, dua-duanya datagram */
    static uint8_t dgR5a[6 + 16], dgR5b[6 + 16];
    uint8_t rdst5[4] = { 8, 8, 4, 4 };
    long nR5a = dnstt_udp_app_build(rdst5, 53, (const uint8_t *)"bersamaan-53", 12, dgR5a, sizeof dgR5a);
    long nR5b = dnstt_udp_app_build(rdst3, 51820, (const uint8_t *)"bersamaan-51820", 15, dgR5b, sizeof dgR5b);
    int rbase5 = cap_count_data_frags(&e.cap);
    fake_app_inject(&e.app, dgR5a, (size_t)nR5a);
    fake_app_inject(&e.app, dgR5b, (size_t)nR5b);
    CHECK(wait_data_frags(&e.cap, rbase5, 2, 5000), "datagram bersamaan 53+51820 tidak jadi kueri datagram");
    {
        /* Urutan echo dua datagram bisa tertukar: terima keduanya. */
        int got53 = 0, got51820 = 0;
        for (int k = 0; k < 2; k++) {
            uint8_t buf[6 + 64]; size_t bl2 = 0;
            if (!fake_app_wait_out(&e.app, buf, sizeof buf, &bl2, 5000)) break;
            uint8_t bip[4]; uint16_t bport; const uint8_t *bpl; size_t bplen;
            if (dnstt_udp_app_parse(buf, bl2, bip, &bport, &bpl, &bplen) != 0) continue;
            if (bport == 53 && bplen == 12 && memcmp(bpl, "bersamaan-53", 12) == 0) got53 = 1;
            if (bport == 51820 && bplen == 15 && memcmp(bpl, "bersamaan-51820", 15) == 0) got51820 = 1;
        }
        CHECK(got53 && got51820, "echo bersamaan tidak lengkap (53=%d 51820=%d)", got53, got51820);
    }
    /* (vi) poll rapat selama peer TURN live: peer 3478/5349 baru saja
     * aktif di atas, jadi kadens poll harus ~150 ms (bukan 500 ms
     * DNS/QUIC): dalam 1200 ms harap >= 5 poll timer. Respons kosong
     * tidak memicu poll instan, jadi ini murni kadens timer. */
    int tp0 = cap_count_polls(&e.cap);
    msleep(1200);
    int tp_delta = cap_count_polls(&e.cap) - tp0;
    printf("poll peer TURN live 1200 ms: %d poll (harap >= 5, kadens rapat)\n", tp_delta);
    CHECK(tp_delta >= 5, "poll peer TURN tidak rapat: %d dalam 1200 ms", tp_delta);
    CHECK(tp_delta <= 14, "poll peer TURN membeludak: %d dalam 1200 ms", tp_delta);
    /* ---------- (fb443) fallback 443 via relay saat datagram mati ---------- */
    SECTION_START();
    printf("== (fb443) fallback 443 via relay ==\n");
    long fb_hb_off = stderr_capture_end("/tmp/test_dgram_client.stderr");
    /* (a) kontrol ON -> 443 berikutnya masuk relay (bukan datagram) */
    uint64_t fb_drops0 = fb443_total_drops(e.sess);
    CHECK(fb_drops0 != (uint64_t)-1, "baca counter buang awal (fb443) gagal");
    fb443_control(&e.app, "q7f3a91c04bd82e6");
    msleep(500); /* pompa memproses frame kontrol */
    static uint8_t dgFB1[6 + 32];
    const char *pFB1 = "fb443-via-relay";
    long nFB1 = dnstt_udp_app_build(rdst2, 443, (const uint8_t *)pFB1, strlen(pFB1), dgFB1, sizeof dgFB1);
    int fbase = cap_count_data_frags(&e.cap);
    fake_app_inject(&e.app, dgFB1, (size_t)nFB1);
    CHECK(fb443_expect_relay_frame(sst, rdst2, 443, (const uint8_t *)pFB1, strlen(pFB1), 5000),
          "datagram 443 sesudah kontrol ON tidak masuk relay");
    msleep(300); /* beri waktu pompa bila (salah) merute via datagram */
    CHECK(cap_count_data_frags(&e.cap) == fbase,
          "datagram 443 sesudah ON JUGA jadi kueri datagram (%d fragmen baru)",
          cap_count_data_frags(&e.cap) - fbase);
    /* Balasan relay 443 sampai ke aplikasi (putaran penuh via relay). */
    static uint8_t repFB[8 + 64];
    long nrepFB = dnstt_udp_frame_encode(rdst2, 443, (const uint8_t *)pFB1, strlen(pFB1), repFB, sizeof repFB);
    CHECK(nrepFB > 0, "encode balasan relay 443 gagal");
    CHECK(dnstt_enet_write(sst, repFB, (size_t)nrepFB) == 0, "tulis balasan relay 443 gagal");
    CHECK(expect_app_echo(&e.app, rdst2, 443, (const uint8_t *)pFB1, strlen(pFB1), 5000),
          "balasan relay 443 tidak sampai ke aplikasi");
    /* Frame kontrol bukan buangan. */
    uint64_t fb_drops1 = fb443_total_drops(e.sess);
    CHECK(fb_drops1 == fb_drops0, "frame kontrol ON menambah counter buang (%llu -> %llu)",
          (unsigned long long)fb_drops0, (unsigned long long)fb_drops1);
    /* (d) frame biasa ke 0.0.0.0:0 TANPA magic persis TIDAK mengubah
     * flag: "bukan-magic" + "q7f3a91c04bd82e6x" (mirip ON tapi 17 byte,
     * bukan 16) — 443 berikut tetap lewat relay. Frame biasa itu
     * sendiri dibuang sebagai tujuan terblokir (0.0.0.0:0). */
    fb443_control(&e.app, "bukan-magic");
    msleep(400);
    fb443_control(&e.app, "q7f3a91c04bd82e6x");
    msleep(400);
    fb443_drain_relay(sst);
    static uint8_t dgFB2[6 + 32];
    const char *pFB2 = "fb443-tetap-relay";
    long nFB2 = dnstt_udp_app_build(rdst2, 443, (const uint8_t *)pFB2, strlen(pFB2), dgFB2, sizeof dgFB2);
    int fbase2 = cap_count_data_frags(&e.cap);
    fake_app_inject(&e.app, dgFB2, (size_t)nFB2);
    CHECK(fb443_expect_relay_frame(sst, rdst2, 443, (const uint8_t *)pFB2, strlen(pFB2), 5000),
          "datagram 443 sesudah frame non-magic TIDAK lagi lewat relay (flag berubah!)");
    CHECK(cap_count_data_frags(&e.cap) == fbase2,
          "datagram 443 sesudah frame non-magic jadi kueri datagram");
    /* (b) kontrol OFF -> 443 kembali jadi kueri datagram */
    fb443_control(&e.app, "q7f3a91c04bd82e60");
    msleep(500);
    static uint8_t dgFB3[6 + 32];
    const char *pFB3 = "fb443-kembali-dgram";
    long nFB3 = dnstt_udp_app_build(rdst2, 443, (const uint8_t *)pFB3, strlen(pFB3), dgFB3, sizeof dgFB3);
    int fbase3 = cap_count_data_frags(&e.cap);
    fake_app_inject(&e.app, dgFB3, (size_t)nFB3);
    CHECK(wait_data_frags(&e.cap, fbase3, 1, 5000), "datagram 443 sesudah kontrol OFF tidak kembali jadi kueri datagram");
    CHECK(expect_app_echo(&e.app, rdst2, 443, (const uint8_t *)pFB3, strlen(pFB3), 5000),
          "echo 443 sesudah kontrol OFF tidak sampai");
    /* Counter relay443 tercetak di heartbeat (biner tes: 3 detik). */
    msleep(3500);
    int fb_hb = count_heartbeat_with_relay443("/tmp/test_dgram_client.stderr", fb_hb_off);
    CHECK(fb_hb >= 1, "tidak ada baris heartbeat dengan counter relay >= 1 di log");
    SECTION_END("(fb443) fallback 443 via relay");

    /* (vi-jumbo) paket jumbo > batas burst cap -> relay langsung,
     * bukan gugur: 16384 B @MTU TXT = 166 fragmen > batas biasa
     * 112 (cap maks 128). Paket kecil tujuan sama sesudahnya tetap
     * datagram (tanpa hukuman tujuan). */
    {
        static uint8_t jpay[16384];
        for (size_t i = 0; i < sizeof jpay; i++) jpay[i] = (uint8_t)(i * 31 + 7);
        static uint8_t dgJ[6 + 16384];
        uint8_t jdst[4] = { 1, 0, 0, 2 };
        long nJ = dnstt_udp_app_build(jdst, 443, jpay, sizeof jpay, dgJ, sizeof dgJ);
        CHECK(nJ > 0, "build datagram jumbo gagal");
        uint64_t jev0 = 0, jrp0 = 0, jbl0 = 0, jev1 = 0, jrp1 = 0, jbl1 = 0;
        CHECK(dnstt_session_dgram_fb_stats(e.sess, &jev0, &jrp0, &jbl0) == 0,
              "counter fallback awal (jumbo) tidak bisa dibaca");
        int jbase = cap_count_data_frags(&e.cap);
        fake_app_inject(&e.app, dgJ, (size_t)nJ);
        uint8_t jhdr[8];
        int jok = stream_read_full_timeout(sst, jhdr, 8, 5000) == 0;
        uint8_t jip[4]; uint16_t jport = 0, jplen = 0;
        if (jok) jok = dnstt_udp_frame_decode_hdr(jhdr, jip, &jport, &jplen) == 0 &&
                       memcmp(jip, jdst, 4) == 0 && jport == 443 &&
                       jplen == sizeof jpay;
        static uint8_t jgot[16384];
        if (jok) jok = stream_read_full_timeout(sst, jgot, sizeof jgot, 5000) == 0 &&
                       memcmp(jgot, jpay, sizeof jpay) == 0;
        CHECK(jok, "paket jumbo 16384 tidak utuh masuk frame relay");
        msleep(300);
        CHECK(cap_count_data_frags(&e.cap) == jbase,
              "paket jumbo JUGA jadi kueri datagram (%d fragmen baru)",
              cap_count_data_frags(&e.cap) - jbase);
        CHECK(dnstt_session_dgram_fb_stats(e.sess, &jev1, &jrp1, &jbl1) == 0 &&
              jrp1 == jrp0 + 1,
              "counter relay jumbo salah: %llu -> %llu",
              (unsigned long long)jrp0, (unsigned long long)jrp1);
        static uint8_t dgJ2[6 + 16];
        long nJ2 = dnstt_udp_app_build(jdst, 443, (const uint8_t *)"sesudah-jumbo", 13,
                                       dgJ2, sizeof dgJ2);
        fake_app_inject(&e.app, dgJ2, (size_t)nJ2);
        CHECK(wait_data_frags(&e.cap, jbase, 1, 5000),
              "paket kecil sesudah jumbo tidak kembali datagram (kena hukuman?)");
        CHECK(expect_app_echo(&e.app, jdst, 443, (const uint8_t *)"sesudah-jumbo", 13, 5000),
              "echo paket kecil sesudah jumbo tidak sampai");
        printf("jumbo 16384 -> relay utuh, paket kecil tetap datagram: OK\n");
        /* TURN 3478 jumbo (handshake besar) boleh relay per-paket,
         * paket suara kecil berikutnya kembali datagram murni —
         * tanpa hukuman tujuan yang mengunci suara di relay. */
        static uint8_t dgT[6 + 16384];
        uint8_t tdst[4] = { 9, 9, 9, 11 };
        long nT = dnstt_udp_app_build(tdst, 3478, jpay, sizeof jpay, dgT, sizeof dgT);
        int tbase = cap_count_data_frags(&e.cap);
        fake_app_inject(&e.app, dgT, (size_t)nT);
        int tok = stream_read_full_timeout(sst, jhdr, 8, 5000) == 0;
        if (tok) tok = dnstt_udp_frame_decode_hdr(jhdr, jip, &jport, &jplen) == 0 &&
                       memcmp(jip, tdst, 4) == 0 && jport == 3478 &&
                       jplen == sizeof jpay;
        if (tok) tok = stream_read_full_timeout(sst, jgot, sizeof jgot, 5000) == 0 &&
                       memcmp(jgot, jpay, sizeof jpay) == 0;
        CHECK(tok, "jumbo TURN 3478 tidak utuh masuk relay");
        static uint8_t dgT2[6 + 16];
        long nT2 = dnstt_udp_app_build(tdst, 3478, (const uint8_t *)"suara-kecil", 11,
                                       dgT2, sizeof dgT2);
        fake_app_inject(&e.app, dgT2, (size_t)nT2);
        CHECK(wait_data_frags(&e.cap, tbase, 1, 5000),
              "paket suara kecil sesudah jumbo TURN tidak kembali datagram");
        CHECK(expect_app_echo(&e.app, tdst, 3478, (const uint8_t *)"suara-kecil", 11, 5000),
              "echo suara kecil sesudah jumbo TURN tidak sampai");
        printf("jumbo TURN relay per-paket, suara kecil kembali datagram: OK\n");
    }
    /* (vi) relay stream mati -> semua UDP tetap datagram */
    CHECK(dnstt_enet_close_stream(sst) == 0, "tutup stream relay pasangan gagal");
    int dead_ok = 0;
    for (int t = 0; t < 3000; t += 20) {
        if (dnstt_session_relay_alive(e.sess) == 0) { dead_ok = 1; break; }
        msleep(20);
    }
    CHECK(dead_ok, "thread balasan relay tidak berhenti sesudah stream tutup");
    static uint8_t dgR6[6 + 32];
    long nR6 = dnstt_udp_app_build(rdst, 53, (const uint8_t *)"sesudah-relay-mati", 18, dgR6, sizeof dgR6);
    fake_app_inject(&e.app, dgR6, (size_t)nR6);
    CHECK(expect_app_echo(&e.app, rdst, 53, (const uint8_t *)"sesudah-relay-mati", 18, 5000),
          "datagram 53 mati sesudah relay stream putus");
    /* Port acak sesudah relay mati: tetap datagram + echo, tidak
     * dibuang dan tidak menunggu fallback. */
    int rbase6 = cap_count_data_frags(&e.cap);
    fake_app_inject(&e.app, dgR3, (size_t)nR3);
    CHECK(wait_data_frags(&e.cap, rbase6, 1, 5000),
          "datagram 51820 sesudah relay mati tidak jadi kueri datagram");
    CHECK(expect_app_echo(&e.app, rdst3, 51820, (const uint8_t *)pR3, strlen(pR3), 5000),
          "echo 51820 sesudah relay mati tidak sampai");
    /* (vi-c) flag ON + relay mati -> 443 TIDAK dibuang, tetap datagram */
    fb443_control(&e.app, "q7f3a91c04bd82e6");
    msleep(500);
    static uint8_t dgFB4[6 + 32];
    const char *pFB4 = "fb443-relay-mati";
    long nFB4 = dnstt_udp_app_build(rdst2, 443, (const uint8_t *)pFB4, strlen(pFB4), dgFB4, sizeof dgFB4);
    int fbase4 = cap_count_data_frags(&e.cap);
    fake_app_inject(&e.app, dgFB4, (size_t)nFB4);
    CHECK(wait_data_frags(&e.cap, fbase4, 1, 5000),
          "datagram 443 (flag ON, relay mati) tidak jadi kueri datagram (dibuang?)");
    CHECK(expect_app_echo(&e.app, rdst2, 443, (const uint8_t *)pFB4, strlen(pFB4), 5000),
          "echo 443 (flag ON, relay mati) tidak sampai");
    fb443_control(&e.app, "q7f3a91c04bd82e60");
    msleep(300);
    SECTION_END("(router) tahap 2 semua-UDP + fallback per-tujuan");

    /* (wake) Pompa nyata + pipa bangun nyata (diagnosa #65-LOG2):
     * urutan kirim -> jawaban (echo server -> wake nyata) -> datagram
     * berikut TETAP mengalir, + heartbeat tercetak. Pada kode lama,
     * wake pertama menggantung pompa di kuras pipa (read blocking)
     * sehingga tidak ada poll instan dan datagram berikut tidak jadi
     * kueri — bagian ini GAGAL. */
    SECTION_START();
    printf("== (wake) pompa nyata + pipa bangun nyata ==\n");
    static struct env e2;
    long hb_off = stderr_capture_end("/tmp/test_dgram_client.stderr");
    if (env_setup(&e2, -1) != 0) {
        fails++;
        printf("GAGAL: setup sesi nyata (wake) gagal\n");
    } else {
        struct dgram_udp_ctx *wu = dgram_udp_ctx_new(18099);
        CHECK(wu != NULL, "dgram_udp_ctx_new gagal");
        int wsv[2] = { -1, -1 };
        if (wu) {
            /* Sandbox memblokir UDP (termasuk loopback): ganti fd UDP
             * ctx dengan socketpair SOCK_DGRAM supaya "datagram" bisa
             * dikirim lewat write() — semantik recv (poll + recvfrom)
             * sama; yang diuji adalah pipa bangun + pompa nyata.
             * Sender jadi socketpair (app_port=0) — peta peer
             * memperlakukannya biasa (kunci ip/port/app_port). */
            CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, wsv) == 0, "socketpair (wake) gagal");
            if (wsv[0] >= 0) { close(wu->fd); wu->fd = wsv[0]; }
            dnstt_dgram_app_io wio = { wu, dgram_udp_recv, dgram_udp_send, NULL, dgram_udp_wake };
            CHECK(dnstt_session_start_dgram_pump(e2.sess, &wio) == 0, "pompa nyata gagal dinyalakan");
        }
        if (wu && wsv[1] >= 0) {
            uint8_t rdst[4] = { 1, 1, 1, 1 };
            /* 3 putaran: datagram -> echo (wake nyata) -> datagram
             * berikut tetap mengalir. Poll instan sesudah echo
             * membuktikan wake sampai + pompa selamat dari kuras. */
            for (int round = 0; round < 3; round++) {
                char payload[32];
                int plen = snprintf(payload, sizeof payload, "wake-env-%d", round);
                uint8_t dg[64];
                int n = dnstt_udp_app_build(rdst, 53, (const uint8_t *)payload, (size_t)plen, dg, sizeof dg);
                CHECK(n > 0, "build datagram putaran %d gagal", round);
                if (n <= 0) break;
                int dbase = cap_count_data_frags(&e2.cap);
                int pbase = cap_count_polls(&e2.cap);
                CHECK(write(wsv[1], dg, (size_t)n) == n, "write datagram putaran %d gagal", round);
                CHECK(wait_data_frags(&e2.cap, dbase, 1, 5000),
                      "datagram putaran %d tidak jadi kueri (pompa gantung?)", round);
                CHECK(wait_polls(&e2.cap, pbase, 1, 3000),
                      "tidak ada poll instan sesudah echo putaran %d (wake tidak jalan / pompa gantung?)", round);
            }
            /* Heartbeat: rx pompa e2 harus 3 (satu per putaran) dan
             * baris heartbeat dengan terima 3 harus tercetak sesudah
             * hb_off (biner tes memakai DNSTT_DGRAM_HEARTBEAT_MS=3000). */
            uint64_t wrx = 0;
            int wexited = -1;
            CHECK(dnstt_session_dgram_pump_stats(e2.sess, NULL, &wrx, NULL, &wexited, NULL) == 0,
                  "baca statistik pompa nyata gagal");
            CHECK(wexited == 0, "pompa nyata keluar sebelum waktunya");
            CHECK(wrx == 3, "pompa nyata terima %llu datagram, harus 3", (unsigned long long)wrx);
            msleep(4000); /* tunggu satu heartbeat (3 detik di biner tes) */
            int hb = count_heartbeat_with_rx("/tmp/test_dgram_client.stderr", wrx, hb_off);
            CHECK(hb >= 1, "tidak ada baris heartbeat pompa nyata (terima %llu) di log",
                  (unsigned long long)wrx);
            /* Cap in-flight tercetak di heartbeat (fluktuasi #68):
             * sesi wake tidak pernah mencapai jendela loss (hanya 3
             * datagram + poll), jadi cap tetap 128. Pada kode lama
             * baris heartbeat tidak memuat "cap" sama sekali. */
            int hbc = count_heartbeat_with_rx_cap("/tmp/test_dgram_client.stderr", wrx, 128, hb_off);
            CHECK(hbc >= 1, "tidak ada baris heartbeat pompa nyata dengan cap 128 di log");
            /* Counter downstream (perbaikan lemot #66): di jalur yang
             * sehat (3 putaran echo lengkap) tidak ada buangan
             * downstream — semuanya 0. */
            uint64_t dexp = 0, dnoslot = 0, dpeer = 0, dother = 0;
            CHECK(dnstt_session_dgram_down_drop_stats(e2.sess, &dexp, &dnoslot, &dpeer, &dother) == 0,
                  "baca counter downstream gagal");
            CHECK(dexp == 0 && dnoslot == 0 && dpeer == 0 && dother == 0,
                  "counter downstream bukan 0 di jalur sehat (%llu/%llu/%llu/%llu)",
                  (unsigned long long)dexp, (unsigned long long)dnoslot,
                  (unsigned long long)dpeer, (unsigned long long)dother);
            /* Counter buang: datagram oversize (16385 byte payload)
             * harus tercatat sebagai oversize, bukan hilang diam-diam.
             * Bangun manual (bukan dnstt_udp_app_build: build itu
             * menolak payload > 16384 duluan) — pompa yang harus
             * membuangnya, seperti bagian (e). */
            uint64_t ov0 = 0, ov1 = 0;
            CHECK(dnstt_session_dgram_drop_stats(e2.sess, NULL, &ov0, NULL, NULL, NULL) == 0,
                  "baca counter buang gagal");
            static uint8_t wbig_pay[16385], wbig_dg[6 + 16385];
            for (size_t i = 0; i < sizeof wbig_pay; i++) wbig_pay[i] = (uint8_t)i;
            memcpy(wbig_dg, rdst, 4); wbig_dg[4] = 0; wbig_dg[5] = 53;
            memcpy(wbig_dg + 6, wbig_pay, sizeof wbig_pay);
            CHECK(write(wsv[1], wbig_dg, sizeof wbig_dg) == (ssize_t)sizeof wbig_dg,
                  "write datagram oversize gagal");
            msleep(700);
            CHECK(dnstt_session_dgram_drop_stats(e2.sess, NULL, &ov1, NULL, NULL, NULL) == 0,
                  "baca counter buang (sesudah) gagal");
            CHECK(ov1 == ov0 + 1, "counter oversize tidak naik (%llu -> %llu)",
                  (unsigned long long)ov0, (unsigned long long)ov1);
        }
        /* e2 sengaja TIDAK di-free: dnstt_session_free men-join thread
         * pompa — pada kode lama pompa itu gantung di read() pipa
         * sehingga free menggantung tes. Proses _exit di akhir, jadi
         * tidak ada kebocoran yang hidup. */
    }
    SECTION_END("(wake) pompa nyata + pipa bangun nyata");

    /* (down-drop) Balasan downstream untuk peer tak dikenal DIHITUNG
     * (perbaikan lemot #66): injeksikan fragmen downstream untuk peer
     * asing (8.8.8.8:53) sementara peer yang dikenal hanya 1.1.1.1 —
     * reassembly lengkap tapi pengirim tak ditemukan, jadi balasan
     * dibuang dan counter peer naik 1; tidak ada balasan ke aplikasi. */
    SECTION_START();
    printf("== (down-drop) balasan peer tak dikenal dihitung ==\n");
    static struct env e3;
    if (env_setup(&e3, -1) != 0) {
        fails++;
        printf("GAGAL: setup sesi nyata (down-drop) gagal\n");
    } else {
        /* Server menelan kueri datagram: hanya jawaban injeksi yang
         * datang, bukan echo — supaya yang diuji hanya injeksi. */
        env_mode_set(&e3, SRV_SWALLOW);
        struct dgram_udp_ctx *du = dgram_udp_ctx_new(18098);
        CHECK(du != NULL, "dgram_udp_ctx_new (down-drop) gagal");
        int dsv[2] = { -1, -1 };
        if (du) {
            CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, dsv) == 0, "socketpair (down-drop) gagal");
            if (dsv[0] >= 0) { close(du->fd); du->fd = dsv[0]; }
            dnstt_dgram_app_io dio = { du, dgram_udp_recv, dgram_udp_send, NULL, dgram_udp_wake };
            CHECK(dnstt_session_start_dgram_pump(e3.sess, &dio) == 0, "pompa nyata (down-drop) gagal dinyalakan");
        }
        if (du && dsv[1] >= 0) {
            uint8_t rdst[4] = { 1, 1, 1, 1 };
            static uint8_t ddg[64];
            const char *dpay = "down-drop-1";
            int dn = dnstt_udp_app_build(rdst, 53, (const uint8_t *)dpay, 11, ddg, sizeof ddg);
            CHECK(dn > 0, "build datagram (down-drop) gagal");
            uint64_t peer0 = 0;
            CHECK(dnstt_session_dgram_down_drop_stats(e3.sess, NULL, NULL, &peer0, NULL) == 0,
                  "baca counter downstream awal gagal");
            CHECK(peer0 == 0, "counter peer awal bukan 0 (%llu)", (unsigned long long)peer0);
            int dbase = cap_count_data_frags(&e3.cap);
            CHECK(write(dsv[1], ddg, (size_t)dn) == dn, "write datagram (down-drop) gagal");
            CHECK(wait_data_frags(&e3.cap, dbase, 1, 5000),
                  "datagram (down-drop) tidak jadi kueri");
            /* Ambil wire kueri datagram DATA yang baru tertangkap
             * (bukan poll: pkt[9] = frag_total != 0), parse ulang
             * jadi qi untuk jawaban injeksi. */
            uint8_t qw[1024]; size_t qw_len = 0; int qfound = 0;
            pthread_mutex_lock(&e3.cap.mu);
            for (int i = e3.cap.count - 1; i >= 0; i--) {
                if (e3.cap.e[i].is_dgram && e3.cap.e[i].pkt_len >= 10 &&
                    e3.cap.e[i].pkt[9] != 0 && e3.cap.e[i].wire_len <= sizeof qw) {
                    memcpy(qw, e3.cap.e[i].wire, e3.cap.e[i].wire_len);
                    qw_len = e3.cap.e[i].wire_len; qfound = 1; break;
                }
            }
            pthread_mutex_unlock(&e3.cap.mu);
            CHECK(qfound, "kueri datagram tidak tertangkap (down-drop)");
            dnstt_query_info qi;
            CHECK(dnstt_server_parse_query(qw, qw_len, DOMAIN, 1232, 0, &qi) == 0,
                  "parse kueri tangkapan gagal");
            /* Fragmen downstream untuk peer ASING (8.8.8.8:53,
             * app_port 40099) — tidak ada di peta peer sesi ini. */
            uint8_t fip[4] = { 8, 8, 8, 8 };
            static uint8_t down[8192];
            long dlen = srv_build_downstream(&e3, (const uint8_t *)dpay, 11, 777,
                                             fip, 53, 40099, down, sizeof down);
            CHECK(dlen > 0, "bangun downstream asing gagal");
            srv_answer(&e3, &qi, down, (size_t)dlen);
            msleep(1500); /* recv_main memproses jawaban */
            uint64_t peer1 = 0;
            CHECK(dnstt_session_dgram_down_drop_stats(e3.sess, NULL, NULL, &peer1, NULL) == 0,
                  "baca counter downstream (sesudah) gagal");
            CHECK(peer1 == peer0 + 1, "counter peer tak dikenal tidak naik (%llu -> %llu)",
                  (unsigned long long)peer0, (unsigned long long)peer1);
            /* Tidak ada balasan ke aplikasi (socketpair sunyi). */
            struct pollfd pfd = { dsv[1], POLLIN, 0 };
            int pr = poll(&pfd, 1, 500);
            CHECK(pr == 0, "balasan peer tak dikenal SAMPAI ke aplikasi (harus dibuang)");
        }
        /* e3 sengaja TIDAK di-free (seperti e2): proses _exit di akhir. */
    }
    SECTION_END("(down-drop) balasan peer tak dikenal dihitung");

    /* (pompa-tahan-EINTR) Ketahanan pompa (diagnosa #63): recv gagal
     * EINTR 3x berturut-turut TIDAK boleh membunuh pompa — datagram
     * sesudahnya tetap mengalir, statistik mencatat eintr, pompa
     * belum keluar. */
    SECTION_START();
    {
        uint64_t polls0 = 0, rx0 = 0, eintr0 = 0;
        int exited0 = -1, eerrno0 = -1;
        CHECK(dnstt_session_dgram_pump_stats(e.sess, &polls0, &rx0, &eintr0, &exited0, &eerrno0) == 0,
              "baca statistik pompa gagal");
        CHECK(exited0 == 0, "pompa sudah keluar sebelum tes EINTR");
        e.app.fail_times = 3;
        e.app.fail_errno = EINTR;
        msleep(600); /* pompa menghabiskan 3 gagal instan + kembali menunggu */
        uint64_t polls1 = 0, rx1 = 0, eintr1 = 0;
        int exited1 = -1, eerrno1 = -1;
        CHECK(dnstt_session_dgram_pump_stats(e.sess, &polls1, &rx1, &eintr1, &exited1, &eerrno1) == 0,
              "baca statistik pompa sesudah EINTR gagal");
        CHECK(exited1 == 0, "pompa mati sesudah recv EINTR (harus tahan)");
        CHECK(eintr1 >= eintr0 + 3, "penghitung eintr tidak naik 3 (dapat %llu, awal %llu)",
              (unsigned long long)eintr1, (unsigned long long)eintr0);
        /* Datagram sesudah EINTR tetap mengalir (pompa hidup). */
        static uint8_t dgE[6 + 32];
        uint8_t pdst[4] = { 8, 8, 8, 8 };
        long nE = dnstt_udp_app_build(pdst, 53, (const uint8_t *)"sesudah-eintr", 13, dgE, sizeof dgE);
        CHECK(nE > 0, "bangun datagram sesudah EINTR gagal");
        fake_app_inject(&e.app, dgE, (size_t)nE);
        CHECK(expect_app_echo(&e.app, pdst, 53, (const uint8_t *)"sesudah-eintr", 13, 8000),
              "datagram sesudah EINTR tidak sampai (pompa mati?)");
    }
    SECTION_END("(pompa-tahan-EINTR) recv EINTR tidak membunuh pompa");

    /* (pompa-keluar-dicatat) Bila recv gagal fatal (EIO), pompa
     * keluar DAN tercatat: exited=1, exit_errno=EIO. Ini bagian
     * TERAKHIR yang memakai pompa — sesudah ini sesi dibebaskan. */
    SECTION_START();
    {
        e.app.fail_times = 1;
        e.app.fail_errno = EIO;
        int exited2 = 0, eerrno2 = 0;
        for (int t = 0; t < 2000; t += 20) {
            uint64_t p = 0, r = 0, ei = 0;
            if (dnstt_session_dgram_pump_stats(e.sess, &p, &r, &ei, &exited2, &eerrno2) != 0) break;
            if (exited2) break;
            msleep(20);
        }
        CHECK(exited2 == 1, "pompa tidak tercatat keluar sesudah recv EIO");
        CHECK(eerrno2 == EIO, "exit_errno bukan EIO (dapat %d)", eerrno2);
    }
    SECTION_END("(pompa-keluar-dicatat) recv fatal tercatat di statistik");

    dnstt_session_free(e.sess);
    if (fails) { printf("TES DGRAM CLIENT: %d GAGAL\n", fails); fflush(stdout); _exit(1); }
    printf("SEMUA TES DGRAM CLIENT LULUS\n");
    fflush(stdout);
    _exit(0);
}
