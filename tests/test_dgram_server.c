/* Tes integrasi server jalur datagram murni v2 (EmbengDNS v3):
 * client KCP+Noise minimal lawan inti server asli lewat transport pipa
 * berisi wire DNS asli; transport UDP server DIPALSUKAN (dalam memori)
 * karena sandbox memblokir semua UDP termasuk loopback.
 *
 * Yang diuji:
 *  (a) query datagram tidak pernah membuat/mengumpani sesi KCP
 *      (parent menghitung baris log "begin session" di stderr anak:
 *      harus tepat 1 = sesi handshake asli);
 *  (b) fragmen upstream -> reassembly -> datagram utuh terkirim via
 *      transport UDP tiruan ke tujuan yang benar (termasuk 2 fragmen
 *      dalam SATU query);
 *  (c) balasan UDP tiruan -> fragmen downstream terenkripsi ->
 *      send_record mengemasnya ke respons (antrean KCP tidak tersentuh
 *      — dibuktikan echo TCP sesudahnya tetap jalan);
 *  (d) datagram + stream TCP bersamaan (satu sesi);
 *  (e) oversize (16385 byte) dibuang; fragmen tag-salah dibuang diam-diam;
 *  (f) poll dijawab kosong bila antrean kosong;
 *  (g) LAZY: sebelum query datagram pertama, pabrik transport UDP
 *      belum pernah dipanggil (0x); sesudah query pertama, tepat 1x;
 *      query datagram pertama untuk CID yang sesinya sudah handshake
 *      langsung diproses (tanpa setup/round-trip tambahan);
 *  (h) DOWNLINK 1200 byte (QUIC) pada EDNS 4096: budget fragmen
 *      mengikuti kapasitas mode+EDNS aktual diplafon 512 byte
 *      plaintext, jadi 3 fragmen di TXT/AAAA/A;
 *  (j) DOWNLINK 300 byte (ukuran balasan TURN) AAAA = 1 fragmen,
 *      dan counter downstream server: balasan peer tak dikenal
 *      terhitung, balasan sah terhitung diterima/antre/ke-client;
 *  (k) CLAMP resolver: EDNS turun 1232->1024, fragmen downstream
 *      mengikuti minimum jendela 30 dtk (plaintext maks 353):
 *      balasan 400 byte = 2 fragmen walau query terakhir 1232,
 *      balasan 300 byte tetap 1 fragmen;
 *  (l) STASH-SKIP: fragmen besar tak muat budget clamp dilewati,
 *      fragmen kecil di belakangnya dikemas duluan, yang besar
 *      tetap terkirim pada query EDNS besar berikutnya;
 *  (m) laporan counter kelas khusus (0.0.0.0:0 + magic) dicegat
 *      server: tidak diteruskan ke transport UDP;
 *  (n) keamanan egress tahap 2 (anak sendiri, sesi segar):
 *      tujuan private/loopback/link-local/CGNAT/multicast/
 *      reserved/port 0 diblokir + terhitung, port acak publik
 *      lolos, banjir datagram kena rate-limit per sesi lalu
 *      pulih sesudah token terisi lagi;
 *  (i) UPLINK 1350 byte: 30 fragmen tidak urut + 1 hilang -> tidak
 *      lengkap & expire bersih sesudah 5 dtk (tanpa macet); kirim ulang
 *      lengkap -> sampai utuh.
 *
 * Fragmen satu datagram mengalir SERENTAK dalam satu sesi (receiver
 * men-enqueue semua fragmen sekaligus; send_record mengemas sebanyak
 * mungkin dalam satu respons) — TIDAK butuh 2 sesi.
 *
 * TIDAK diuji di sini (butuh UDP beneran / HP): soket UDP sungguhan,
 * sendto/recvfrom server ke internet, dan tes lapangan (VPS/HP). */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <time.h>
#include "../src/base32.h"
#include "../src/dnstt_dgram.h"
#include "../src/dnstt_dns.h"
#include "../src/dnstt_kcp.h"
#include "../src/dnstt_kcp_stream.h"
#include "../src/dnstt_noise.h"
#include "../src/dnstt_server.h"
#include "../src/dnstt_smux.h"
#include "../src/dnstt_udp_relay.h"

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("GAGAL: " __VA_ARGS__); printf("\n"); fails++; } \
} while (0)
static const char *DOMAIN = "t.example.com";

/* ================= antrean wire (pola test_server_e2e.c) ================= */
#define WQ_MAX 512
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

/* ================= transport UDP palsu (dalam memori) ================= */
/* send() server -> dicatat di antrean "terkirim" (tes memeriksanya);
 * recv() server <- balasan yang disuntikkan tes. Satu fake per panggilan
 * pabrik; pabrik dicatat di registry supaya tes tahu berapa kali
 * dipanggil (uji lazy) dan fake mana yang dipakai sesi. destroy()
 * sengaja TIDAK membebaskan struct (tes masih memegangnya; proses anak
 * _exit sesudahnya). */
#define FAKE_Q 64
struct fake_dgram {
    pthread_mutex_t mu; pthread_cond_t cond; int closed;
    uint8_t sip[FAKE_Q][4]; uint16_t sport[FAKE_Q];
    uint8_t spay[FAKE_Q][DNSTT_DGRAM_MAX_PLAINTEXT]; size_t slen[FAKE_Q];
    int shead, stail, scount;
    uint8_t rip[FAKE_Q][4]; uint16_t rport[FAKE_Q];
    uint8_t rpay[FAKE_Q][DNSTT_DGRAM_MAX_PLAINTEXT]; size_t rlen[FAKE_Q];
    int rhead, rtail, rcount;
};
static struct fake_dgram *g_fakes[16];
static int g_nfakes = 0;
static int fake_send(void *ctx, const uint8_t ip[4], uint16_t port, const uint8_t *payload, size_t len) {
    struct fake_dgram *f = ctx;
    pthread_mutex_lock(&f->mu);
    if (f->scount < FAKE_Q && len <= DNSTT_DGRAM_MAX_PLAINTEXT) {
        memcpy(f->sip[f->stail], ip, 4); f->sport[f->stail] = port;
        if (len) memcpy(f->spay[f->stail], payload, len);
        f->slen[f->stail] = len;
        f->stail = (f->stail + 1) % FAKE_Q; f->scount++;
        pthread_cond_broadcast(&f->cond);
    }
    pthread_mutex_unlock(&f->mu);
    return 0;
}
static int fake_recv(void *ctx, uint8_t ip[4], uint16_t *port, uint8_t *payload, size_t cap, size_t *out_len, int timeout_ms) {
    struct fake_dgram *f = ctx;
    struct timespec dl; clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += timeout_ms / 1000; dl.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }
    pthread_mutex_lock(&f->mu);
    while (f->rcount == 0 && !f->closed) {
        if (pthread_cond_timedwait(&f->cond, &f->mu, &dl) != 0) break;
    }
    int rc = 0;
    if (f->closed) rc = -1;
    else if (f->rcount > 0) {
        if (f->rlen[f->rhead] > cap) { f->rhead = (f->rhead + 1) % FAKE_Q; f->rcount--; rc = 0; }
        else {
            memcpy(ip, f->rip[f->rhead], 4); *port = f->rport[f->rhead];
            if (f->rlen[f->rhead]) memcpy(payload, f->rpay[f->rhead], f->rlen[f->rhead]);
            *out_len = f->rlen[f->rhead];
            f->rhead = (f->rhead + 1) % FAKE_Q; f->rcount--;
            rc = 1;
        }
    }
    pthread_mutex_unlock(&f->mu);
    return rc;
}
static void fake_close(void *ctx) {
    struct fake_dgram *f = ctx;
    pthread_mutex_lock(&f->mu); f->closed = 1; pthread_cond_broadcast(&f->cond); pthread_mutex_unlock(&f->mu);
}
static void fake_destroy(void *ctx) { (void)ctx; /* sengaja tidak free: tes masih memegangnya */ }
static dnstt_udp_transport *fake_factory(void *ctx) {
    (void)ctx;
    struct fake_dgram *f = calloc(1, sizeof *f);
    if (!f) return NULL;
    pthread_mutex_init(&f->mu, NULL); pthread_cond_init(&f->cond, NULL);
    if (g_nfakes < 16) g_fakes[g_nfakes++] = f;
    dnstt_udp_transport *tp = calloc(1, sizeof *tp);
    if (!tp) return NULL;
    tp->ctx = f; tp->send = fake_send; tp->recv = fake_recv; tp->close = fake_close; tp->destroy = fake_destroy;
    return tp;
}
/* Ambil satu datagram terkirim (tunggu sampai timeout_ms). -1 bila tak ada. */
static long fake_wait_sent(struct fake_dgram *f, uint8_t ip[4], uint16_t *port,
                           uint8_t *payload, size_t cap, int timeout_ms) {
    struct timespec dl; clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += timeout_ms / 1000; dl.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }
    pthread_mutex_lock(&f->mu);
    while (f->scount == 0 && !f->closed) {
        if (pthread_cond_timedwait(&f->cond, &f->mu, &dl) != 0) break;
    }
    long rc = -1;
    if (f->scount > 0) {
        memcpy(ip, f->sip[f->shead], 4); *port = f->sport[f->shead];
        if (f->slen[f->shead] > cap) { f->shead = (f->shead + 1) % FAKE_Q; f->scount--; rc = -2; }
        else {
            if (f->slen[f->shead]) memcpy(payload, f->spay[f->shead], f->slen[f->shead]);
            rc = (long)f->slen[f->shead];
            f->shead = (f->shead + 1) % FAKE_Q; f->scount--;
        }
    }
    pthread_mutex_unlock(&f->mu);
    return rc;
}
/* Suntikkan satu balasan UDP untuk dibaca thread penerima server. */
static void fake_inject(struct fake_dgram *f, const uint8_t ip[4], uint16_t port,
                        const uint8_t *payload, size_t len) {
    pthread_mutex_lock(&f->mu);
    if (f->rcount < FAKE_Q && len <= DNSTT_DGRAM_MAX_PLAINTEXT) {
        memcpy(f->rip[f->rtail], ip, 4); f->rport[f->rtail] = port;
        if (len) memcpy(f->rpay[f->rtail], payload, len);
        f->rlen[f->rtail] = len;
        f->rtail = (f->rtail + 1) % FAKE_Q; f->rcount++;
        pthread_cond_broadcast(&f->cond);
    }
    pthread_mutex_unlock(&f->mu);
}

/* ================= echo TCP upstream (parent) ================= */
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

/* ================= client KCP+Noise minimal ================= */
/* Bukan dnstt_session: sesi itu menyembunyikan objek Noise-nya, dan tes
 * butuh kunci datagram sisi client (dnstt_noise_dgram_key). Jadi client
 * minimal ini memakai dnstt_kcp_stream + dnstt_noise_client_new
 * langsung, dengan pola transport yang sama (query TXT/A/AAAA via pipa,
 * jawaban di-extract + di-deframe + diberi makan ke KCP). */
struct mini_client {
    struct wq *q_c2s, *q_s2c;
    struct wq dgram_resp;        /* wire respons query datagram (menurut DNS id) */
    dnstt_client_id cid;
    uint32_t conv;
    dnstt_mode mode;
    dnstt_kcp_stream *ks;
    dnstt_noise *noise;
    dnstt_smux_session *smux;
    dnstt_dgram_cipher *up, *down;
    uint8_t key[32];
    uint16_t next_dns_id;        /* KCP: 1.. ; datagram: 0xD000.. */
    uint16_t next_dgram_id;
    pthread_t recv_thread;
    volatile int dead;
};
static void sys_rng(uint8_t *buf, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) { size_t r = fread(buf, 1, n, f); fclose(f); if (r == n) return; }
    for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)(0xA0 + i);
}
static int mc_kcp_output(const uint8_t *pkt, size_t len, void *user) {
    struct mini_client *mc = user;
    char qname[DNSTT_QNAME_MAX];
    int q = dnstt_encode_qname(&mc->cid, pkt, len, DOMAIN, sys_rng, qname, sizeof qname);
    if (q < 0) return -1;
    uint8_t wire[2048];
    int id = __atomic_add_fetch(&mc->next_dns_id, 1, __ATOMIC_RELAXED);
    int w = dnstt_build_query_wire_typed_edns((uint16_t)id, qname,
                                              dnstt_mode_qtype(mc->mode), 4096,
                                              wire, sizeof wire);
    if (w < 0) return -1;
    return wq_push(mc->q_c2s, wire, (size_t)w);
}
/* Poll kosong berkala (ala poll_main dnstt_session): tanpa ini,
 * downstream KCP macet — send_record hanya menunggu paket downstream
 * PERTAMA (ACK KCP datang duluan, respons langsung dikirim ACK-only),
 * dan sesudah ACK itu client tidak punya lagi yang perlu dikirim
 * sehingga server tidak pernah mendapat query untuk mengantar msg2/
 * data berikutnya. Poll tiap 100 ms menjaga aliran tetap jalan. */
static void *mc_poll_main(void *arg) {
    struct mini_client *mc = arg;
    while (!mc->dead) {
        char qname[DNSTT_QNAME_MAX];
        if (dnstt_encode_qname(&mc->cid, NULL, 0, DOMAIN, sys_rng, qname, sizeof qname) >= 0) {
            uint8_t wire[2048];
            int id = __atomic_add_fetch(&mc->next_dns_id, 1, __ATOMIC_RELAXED);
            int w = dnstt_build_query_wire_typed_edns((uint16_t)id, qname,
                                                      dnstt_mode_qtype(mc->mode), 4096,
                                                      wire, sizeof wire);
            if (w > 0) wq_push(mc->q_c2s, wire, (size_t)w);
        }
        struct timespec ts = { 0, 100 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    return NULL;
}
struct feed_ctx { struct mini_client *mc; };
static void feed_cb(const uint8_t *pkt, size_t n, void *ctx) {
    struct feed_ctx *fc = ctx;
    dnstt_kcp_stream_input(fc->mc->ks, pkt, n);
}
static void *mc_recv_main(void *arg) {
    struct mini_client *mc = arg;
    uint8_t wire[8192], payload[8192];
    while (!mc->dead) {
        int n = wq_pop(mc->q_s2c, wire, sizeof wire, 200);
        if (n <= 0) continue;
        uint16_t id = (uint16_t)((wire[0] << 8) | wire[1]);
        if (id >= 0xD000) {   /* respons query datagram: teruskan ke antrean tes */
            wq_push(&mc->dgram_resp, wire, (size_t)n);
            continue;
        }
        int plen = dnstt_extract_downstream(wire, (size_t)n, DOMAIN, mc->mode, payload, sizeof payload);
        if (plen <= 0) continue;
        struct feed_ctx fc = { mc };
        dnstt_decode_downstream_mode(payload, (size_t)plen, mc->mode, feed_cb, &fc);
    }
    return NULL;
}
static int mc_handshake(struct mini_client *mc, const uint8_t pub[32]) {
    /* MTU KCP client HARUS <= 223 (DNSTT_MAX_PACKET): segmen KCP yang
     * lebih besar tidak bisa di-encode jadi query (length 1 byte) dan
     * diam-diam dibuang mc_kcp_output — dulu mtu 932 untuk TXT bikin
     * segmen smux ~900 byte tak pernah sampai ke server (tes (d) gagal:
     * tidak ada "begin stream", echo 0 byte). Pakai rumus produksi yang
     * sama dengan dnstt_session (kapasitas nama domain). */
    int mtu = dnstt_kcp_mtu_for_domain(DOMAIN);
    if (mtu < 0) mtu = 80;
    mc->ks = dnstt_kcp_stream_new(mc->conv, mtu, mc_kcp_output, mc);
    if (!mc->ks) return -1;
    dnstt_io io = dnstt_kcp_stream_io(mc->ks);
    mc->noise = dnstt_noise_client_new(&io, pub);
    if (!mc->noise) return -1;
    if (dnstt_noise_dgram_key(mc->noise, mc->key) != 0) return -1;
    mc->up = dnstt_dgram_cipher_new(mc->key, 0);
    mc->down = dnstt_dgram_cipher_new(mc->key, 1);
    if (!mc->up || !mc->down) return -1;
    return 0;
}
struct noise_io_ctx { dnstt_noise *n; };
static int nw_write(void *ctx, const uint8_t *b, size_t n) { return dnstt_noise_write(((struct noise_io_ctx *)ctx)->n, b, n); }
static int nw_read(void *ctx, uint8_t *b, size_t n) { return dnstt_noise_read(((struct noise_io_ctx *)ctx)->n, b, n); }

/* ================= pompa query KCP client -> server ================= */
struct srv_tp { struct wq *out; };
static int srv_send(void *ctx, const void *addr, size_t addr_len, const uint8_t *w, size_t n) {
    (void)addr; (void)addr_len;
    struct srv_tp *p = ctx;
    return wq_push(p->out, w, n);
}
struct pump_ctx { struct wq *in; dnstt_server *sv; };
static void *pump_main_fn(void *arg) {
    struct pump_ctx *pc = arg;
    uint8_t wire[8192];
    int token = 1;
    for (;;) {
        int n = wq_pop(pc->in, wire, sizeof wire, 200);
        if (n <= 0) continue;
        dnstt_server_input(pc->sv, &token, sizeof token, wire, (size_t)n);
    }
    return NULL;
}

/* ================= bantu query datagram (sisi tes) ================= */
/* Bangun wire query datagram dari payload mentah qi.payload
 * (CID + padding + [len, fragmen]*). */
static int build_dgram_wire_edns(const uint8_t *payload, size_t payload_len,
                            uint16_t qtype, uint16_t id, int edns,
                            uint8_t *wire, size_t cap) {
    char enc[1024];
    int e = base32_encode(payload, payload_len, enc, sizeof enc);
    if (e < 0) return -1;
    char qname[DNSTT_QNAME_MAX];
    size_t o = 0;
    for (int i = 0; i < e; i += 63) {
        int chunk = e - i > 63 ? 63 : e - i;
        if (o) qname[o++] = '.';
        if (o + (size_t)chunk + 1 + strlen(DOMAIN) + 4 > sizeof qname) return -1;
        memcpy(qname + o, enc + i, (size_t)chunk); o += (size_t)chunk;
    }
    /* label marker "d0" sebagai label data TERAKHIR sebelum domain */
    memcpy(qname + o, ".d0.", 4); o += 4;
    strcpy(qname + o, DOMAIN); o += strlen(DOMAIN);
    return dnstt_build_query_wire_typed_edns(id, qname, qtype, edns, wire, cap);
}
static int build_dgram_wire(const uint8_t *payload, size_t payload_len,
                            uint16_t qtype, uint16_t id, uint8_t *wire, size_t cap) {
    return build_dgram_wire_edns(payload, payload_len, qtype, id, 4096, wire, cap);
}
/* payload satu fragmen: CID + [224+3, 3 byte acak] + [len, fragmen] */
static size_t payload_one_frag(const uint8_t cid[8], const uint8_t *frag, size_t flen, uint8_t *out) {
    size_t o = 0;
    memcpy(out + o, cid, 8); o += 8;
    out[o++] = 224 + 3; out[o++] = 0xA0; out[o++] = 0xA1; out[o++] = 0xA2;
    out[o++] = (uint8_t)flen; memcpy(out + o, frag, flen); o += flen;
    return o;
}
/* Kirim satu fragmen sebagai satu query datagram; return DNS id (0 bila gagal). */
static uint16_t send_dgram_frag(struct mini_client *mc, dnstt_server *sv,
                                const uint8_t *frag, size_t flen) {
    static uint8_t payload[1024], wire[4096];
    size_t plen = payload_one_frag(mc->cid.id, frag, flen, payload);
    uint16_t id = mc->next_dgram_id++;
    int w = build_dgram_wire(payload, plen, dnstt_mode_qtype(mc->mode), id, wire, sizeof wire);
    if (w < 0) return 0;
    int token = 1;
    dnstt_server_input(sv, &token, sizeof token, wire, (size_t)w);
    return id;
}
/* Kirim query datagram dengan payload mentah (banyak fragmen dalam satu
 * query); return DNS id. */
static uint16_t send_dgram_raw(struct mini_client *mc, dnstt_server *sv,
                               const uint8_t *payload, size_t plen) {
    static uint8_t wire[4096];
    uint16_t id = mc->next_dgram_id++;
    int w = build_dgram_wire(payload, plen, dnstt_mode_qtype(mc->mode), id, wire, sizeof wire);
    if (w < 0) return 0;
    int token = 1;
    dnstt_server_input(sv, &token, sizeof token, wire, (size_t)w);
    return id;
}
/* Kirim poll; return DNS id. */
static uint16_t send_dgram_poll(struct mini_client *mc, dnstt_server *sv) {
    static uint8_t frag[64];
    long n = dnstt_dgram_build_poll(mc->up, frag, sizeof frag);
    if (n < 0) return 0;
    return send_dgram_frag(mc, sv, frag, (size_t)n);
}
/* Kirim poll dengan EDNS tertentu (simulasi clamp resolver). */
static uint16_t send_dgram_poll_edns(struct mini_client *mc, dnstt_server *sv,
                                     int edns) {
    static uint8_t frag[64], payload[1024], wire[4096];
    long n = dnstt_dgram_build_poll(mc->up, frag, sizeof frag);
    if (n < 0) return 0;
    size_t plen = payload_one_frag(mc->cid.id, frag, (size_t)n, payload);
    uint16_t id = mc->next_dgram_id++;
    int w = build_dgram_wire_edns(payload, plen, dnstt_mode_qtype(mc->mode),
                                  id, edns, wire, sizeof wire);
    if (w < 0) return 0;
    int token = 1;
    dnstt_server_input(sv, &token, sizeof token, wire, (size_t)w);
    return id;
}
/* Tunggu wire respons query datagram dengan id yang diminta. Respons
 * basi (dari poll sebelumnya yang sempat timeout) dilewati. */
static int wait_dgram_resp(struct mini_client *mc, uint16_t want_id, uint8_t *wire, size_t cap, int timeout_ms) {
    uint8_t tmp[8192];
    /* Hitung timeout dari jam NYATA (monotonik), bukan dari jumlah
     * chunk: versi lama menambah 500 ms per item yang di-pop walau
     * pop-nya instan — drain yang harus membuang ~160 respons basi
     * (burst oversize) jadi "timeout" sesudah ~10 buangan padahal baru
     * beberapa ms berlalu. */
    uint32_t start = dnstt_now_ms();
    while ((int32_t)(dnstt_now_ms() - start) < timeout_ms) {
        int remain = timeout_ms - (int)(dnstt_now_ms() - start);
        int chunk = remain > 500 ? 500 : remain;
        int n = wq_pop(&mc->dgram_resp, tmp, sizeof tmp, chunk);
        if (n <= 0) continue;
        uint16_t id = (uint16_t)((tmp[0] << 8) | tmp[1]);
        if (id != want_id) continue;   /* basi: lewati */
        if ((size_t)n > cap) return -1;
        memcpy(wire, tmp, (size_t)n);
        return n;
    }
    return -1;
}
/* Tunggu (dan buang) respons untuk id-id datagram [first, first+count).
 * Dipakai sesudah fase pengiriman upstream: record datagram yang belum
 * terjawab akan "memakan" fragmen downstream yang di-inject sesudahnya
 * (send_record menempelkan fragmen antre ke record datagram pertama yang
 * diproses — itu perilaku benar, tapi tes harus menguras record basi
 * dulu supaya fragmen sampai ke poll pengumpul). */
static int drain_dgram_ids(struct mini_client *mc, uint16_t first, int count) {
    static uint8_t wire[8192];
    for (int i = 0; i < count; i++) {
        int w = wait_dgram_resp(mc, (uint16_t)(first + i), wire, sizeof wire, 5000);
        if (w < 0) return -1;
    }
    return 0;
}
/* Ekstrak fragmen-fragmen dari satu wire respons (mode sesi).
 * frags[i] = satu fragmen mentah (diawali "DG"). Return jumlah fragmen, -1 bila rusak. */
#define MAX_FRAGS 300
/* 1024: fragmen downstream kini bisa 512 plaintext + 35 header/tag. */
struct fragbag { uint8_t data[MAX_FRAGS][1024]; size_t len[MAX_FRAGS]; int n; };
static void collect_cb(const uint8_t *pkt, size_t n, void *ctx) {
    struct fragbag *b = ctx;
    if (b->n >= MAX_FRAGS || n > sizeof b->data[0]) return;
    memcpy(b->data[b->n], pkt, n); b->len[b->n] = n; b->n++;
}
static int extract_frags(struct mini_client *mc, const uint8_t *wire, size_t wlen, struct fragbag *bag) {
    static uint8_t payload[8192];
    int plen = dnstt_extract_downstream(wire, wlen, DOMAIN, mc->mode, payload, sizeof payload);
    if (plen < 0) return -1;
    if (plen == 0) return 0;
    bag->n = 0;
    dnstt_decode_downstream_mode(payload, (size_t)plen, mc->mode, collect_cb, bag);
    return bag->n;
}
/* Pecah datagram jadi fragmen-fragmen terenkripsi (sisi client).
 * chunk = plaintext per fragmen. Return jumlah fragmen, -1 bila gagal. */
static int make_frags(struct mini_client *mc, uint32_t dg_id,
                      const uint8_t ip[4], uint16_t port, uint16_t app_port,
                      const uint8_t *data, size_t len, size_t chunk,
                      uint8_t frags[][512], size_t *flen) {
    size_t total = (len + chunk - 1) / chunk;
    if (total == 0) total = 1;
    if (total > DNSTT_DGRAM_MAX_FRAGS) return -1;
    for (size_t i = 0; i < total; i++) {
        size_t off = i * chunk;
        size_t cl = len - off > chunk ? chunk : len - off;
        long n = dnstt_dgram_encrypt(mc->up, dg_id, (uint8_t)i, (uint8_t)total,
                                     ip, port, app_port, data + off, cl,
                                     frags[i], 512);
        if (n < 0) return -1;
        flen[i] = (size_t)n;
    }
    return (int)total;
}
/* Kirim datagram upstream (burst: semua query diumpankan berurutan tanpa
 * menunggu respons — send_record memotong tunggu 150ms-nya sendiri bila
 * query berikut sudah antre). order = urutan indeks fragmen (NULL =
 * berurutan); skip = indeks yang TIDAK dikirim (-1 = semua). */
static int send_datagram_up(struct mini_client *mc, dnstt_server *sv, uint32_t dg_id,
                            const uint8_t ip[4], uint16_t port, uint16_t app_port,
                            const uint8_t *data, size_t len, size_t chunk,
                            const int *order, int norder, int skip) {
    static uint8_t frags[300][512];
    static size_t flen[300];
    int total = make_frags(mc, dg_id, ip, port, app_port, data, len, chunk, frags, flen);
    if (total < 0) return -1;
    for (int k = 0; k < (order ? norder : total); k++) {
        int idx = order ? order[k] : k;
        if (idx == skip || idx < 0 || idx >= total) continue;
        if (send_dgram_frag(mc, sv, frags[idx], flen[idx]) == 0) return -1;
        /* Jeda 2 ms antar fragmen: server_input membuang record bila
         * antrean record penuh (RECORD_QUEUE_MAX 100, persis Go) —
         * tanpa jeda, burst 164 fragmen langsung (oversize) melampaui
         * antrean sementara send thread mengejar, dan respons yang
         * hilang membuat drain fase (e) gagal. Jeda ini HANYA pacing
         * harness (client asli sudah dibatasi jendela in-flight);
         * perilaku buang-bila-penuh server TIDAK diubah. */
        struct timespec ts = { 0, 2 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    return total;
}
/* Kumpulkan balasan downstream sampai lengkap (poll berulang): dekripsi
 * tiap fragmen (cipher down client), susun menurut frag_idx.
 * Return 0 + *out_len terisi bila lengkap; -1 bila timeout.
 * *resp_with_frags = jumlah respons yang membawa >=1 fragmen. */
static int collect_down(struct mini_client *mc, dnstt_server *sv,
                        const uint8_t exp_ip[4], uint16_t exp_port, uint16_t exp_app,
                        uint8_t *out, size_t cap, int timeout_ms, int *resp_with_frags) {
    static uint8_t chunks[300][1024];
    static size_t chunk_len[300];
    static int have[300];
    memset(have, 0, sizeof have);
    int total = -1, got = 0, nresp = 0;
    uint32_t start = 0;
    /* jam kasar: hitung dari jumlah poll (tiap poll <= ~150ms tunggu + proses) */
    int polls = 0, max_polls = timeout_ms / 100 + 4;
    while (polls < max_polls) {
        if (total > 0 && got >= total) break;
        uint16_t id = send_dgram_poll(mc, sv);
        if (id == 0) return -1;
        polls++;
        uint8_t wire[8192];
        int w = wait_dgram_resp(mc, id, wire, sizeof wire, 3000);
        if (w < 0) continue;   /* timeout respons: poll lagi */
        struct fragbag bag;
        int nf = extract_frags(mc, wire, (size_t)w, &bag);
        if (nf < 0) return -1;
        if (nf == 0) continue;
        nresp++;
        for (int i = 0; i < nf; i++) {
            if (bag.len[i] < 2 || bag.data[i][0] != 'D' || bag.data[i][1] != 'G') {
                printf("GAGAL: respons datagram berisi bukan-fragmen (%zu byte, awal %02x %02x)\n",
                       bag.len[i], bag.len[i] > 0 ? bag.data[i][0] : 0, bag.len[i] > 1 ? bag.data[i][1] : 0);
                fails++;
                return -1;
            }
            uint32_t did; uint8_t fi, ft; uint8_t pip[4]; uint16_t pp, ap;
            uint8_t plain[1024];
            long pl = dnstt_dgram_decrypt(mc->down, bag.data[i], bag.len[i],
                                          &did, &fi, &ft, pip, &pp, &ap, plain, sizeof plain);
            if (pl < 0) { printf("GAGAL: fragmen downstream tidak bisa didekripsi\n"); fails++; return -1; }
            if (memcmp(pip, exp_ip, 4) != 0 || pp != exp_port || ap != exp_app) {
                printf("GAGAL: fragmen downstream peer salah (%d.%d.%d.%d:%u app %u)\n",
                       pip[0], pip[1], pip[2], pip[3], pp, ap);
                fails++;
                return -1;
            }
            if (total < 0) total = ft;
            if (ft != (uint8_t)total) { printf("GAGAL: frag_total tidak konsisten\n"); fails++; return -1; }
            if (!have[fi]) {
                have[fi] = 1;
                if ((size_t)pl > sizeof chunks[0]) return -1;
                memcpy(chunks[fi], plain, (size_t)pl); chunk_len[fi] = (size_t)pl;
                got++;
            }
        }
    }
    (void)start;
    if (total < 0 || got < total) return -1;
    size_t off = 0;
    for (int i = 0; i < total; i++) {
        if (off + chunk_len[i] > cap) return -1;
        memcpy(out + off, chunks[i], chunk_len[i]); off += chunk_len[i];
    }
    if (resp_with_frags) *resp_with_frags = nresp;
    return 0;
}

/* ================= setup satu putaran ================= */
struct env { struct wq q_c2s, q_s2c; struct srv_tp stp; dnstt_server *sv; struct mini_client mc; };
static int env_setup(struct env *e, const uint8_t priv[32], const uint8_t pub[32], dnstt_mode mode) {
    memset(e, 0, sizeof *e);
    wq_init(&e->q_c2s); wq_init(&e->q_s2c); wq_init(&e->mc.dgram_resp);
    e->stp.out = &e->q_s2c;
    dnstt_server_transport transport = { &e->stp, srv_send };
    e->sv = dnstt_server_new(&transport, DOMAIN, priv, "127.0.0.1:19002", DNSTT_MODE_AUTO, 1232);
    if (!e->sv) return -1;
    dnstt_server_set_udp_factory(e->sv, fake_factory, NULL);
    struct pump_ctx *pc = malloc(sizeof *pc);
    if (!pc) return -1;
    pc->in = &e->q_c2s; pc->sv = e->sv;
    pthread_t pt;
    pthread_create(&pt, NULL, pump_main_fn, pc);
    struct mini_client *mc = &e->mc;
    mc->q_c2s = &e->q_c2s; mc->q_s2c = &e->q_s2c;
    mc->mode = mode;
    memcpy(mc->cid.id, (uint8_t[]){1, 2, 3, 4, 5, 6, 7, 8}, 8);
    mc->conv = 0x12345678;
    mc->next_dns_id = 0; mc->next_dgram_id = 0xD000;
    pthread_create(&mc->recv_thread, NULL, mc_recv_main, mc);
    pthread_t poll_th;
    pthread_create(&poll_th, NULL, mc_poll_main, mc);
    pthread_detach(poll_th);
    if (mc_handshake(mc, pub) != 0) return -1;
    return 0;
}
static void print_frag_table(void) {
    printf("jumlah fragmen untuk datagram 1200 byte (downlink, EDNS 4096) per mode:\n");
    const dnstt_mode modes[4] = { DNSTT_MODE_TXT, DNSTT_MODE_AAAA, DNSTT_MODE_A, DNSTT_MODE_NULL };
    for (int i = 0; i < 4; i++) {
        size_t mp = dnstt_dgram_max_plaintext_down_limit(modes[i], 4096);
        size_t nf = mp ? (1200 + mp - 1) / mp : 0;
        printf("  mode %-5s: max plaintext/fragmen %zu byte -> %zu fragmen\n",
               dnstt_mode_name(modes[i]), mp, nf);
    }
}
static int hexval(char c) { return c <= '9' ? c - '0' : c <= 'f' ? c - 'a' + 10 : c - 'A' + 10; }
static void unhex(const char *s, uint8_t *out, size_t n) { for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(hexval(s[2*i]) * 16 + hexval(s[2*i+1])); }

/* ================= anak TXT: alur utama + lazy + 1350 + 1200 ================= */
static int run_txt_child(const uint8_t priv[32], const uint8_t pub[32]) {
    static struct env e;
    if (env_setup(&e, priv, pub, DNSTT_MODE_TXT) != 0) { printf("[txt] GAGAL setup/handshake\n"); return 1; }
    printf("[txt] handshake client <-> server: OK\n");
    struct mini_client *mc = &e.mc;
    dnstt_server *sv = e.sv;
    /* (g) LAZY: sebelum query datagram pertama, transport belum dibuat. */
    CHECK(g_nfakes == 0, "[txt] LAZY GAGAL: pabrik transport dipanggil %d kali sebelum query datagram pertama", g_nfakes);
    print_frag_table();
    uint8_t ip8888[4] = { 8, 8, 8, 8 };
    uint8_t ip1111[4] = { 1, 1, 1, 1 };
    uint8_t ip9999[4] = { 9, 9, 9, 9 };
    uint8_t ip8844[4] = { 8, 8, 4, 4 };
    /* (f) poll dengan antrean kosong -> dijawab kosong. Query datagram
     * PERTAMA ini sekaligus membuat state datagram (lazy) — dan harus
     * langsung dijawab dengan benar (tanpa setup tambahan). */
    {
        uint16_t id = send_dgram_poll(mc, sv);
        CHECK(id != 0, "[txt] GAGAL kirim poll pertama");
        uint8_t wire[8192];
        int w = wait_dgram_resp(mc, id, wire, sizeof wire, 3000);
        CHECK(w > 0, "[txt] GAGAL tunggu respons poll pertama");
        struct fragbag bag;
        int nf = w > 0 ? extract_frags(mc, wire, (size_t)w, &bag) : -1;
        CHECK(nf == 0, "[txt] poll kosong dijawab %d fragmen (harap 0)", nf);
        CHECK(g_nfakes == 1, "[txt] LAZY GAGAL: sesudah query datagram pertama pabrik dipanggil %d kali (harap 1)", g_nfakes);
        printf("[txt] poll pertama (lazy setup) dijawab kosong: OK\n");
    }
    /* (a) query datagram CID tak dikenal: dijawab kosong, tanpa sesi KCP
     * (parent memeriksa log "begin session" == 1). */
    {
        uint8_t junk[40]; memset(junk, 0x55, sizeof junk);
        uint8_t payload[1024];
        size_t plen = payload_one_frag((uint8_t[]){9, 9, 9, 9, 9, 9, 9, 9}, junk, sizeof junk, payload);
        uint16_t id = send_dgram_raw(mc, sv, payload, plen);
        CHECK(id != 0, "[txt] GAGAL kirim query CID tak dikenal");
        uint8_t wire[8192];
        int w = wait_dgram_resp(mc, id, wire, sizeof wire, 3000);
        CHECK(w > 0, "[txt] GAGAL tunggu respons CID tak dikenal");
        struct fragbag bag;
        int nf = w > 0 ? extract_frags(mc, wire, (size_t)w, &bag) : -1;
        CHECK(nf == 0, "[txt] CID tak dikenal dijawab %d fragmen (harap 0)", nf);
        printf("[txt] query datagram CID tak dikenal dijawab kosong: OK\n");
    }
    /* (e, sebagian) fragmen tag-salah: dibuang diam-diam, server tetap jalan. */
    {
        static uint8_t data[20], frags[4][512]; static size_t flen[4];
        for (int i = 0; i < 20; i++) data[i] = (uint8_t)(i + 1);
        int total = make_frags(mc, 0x900, ip8888, 53, 18081, data, sizeof data, 45, frags, flen);
        CHECK(total == 1, "[txt] setup fragmen tag-salah");
        frags[0][25] ^= 0x01;   /* rusak 1 bit ciphertext */
        CHECK(send_dgram_frag(mc, sv, frags[0], flen[0]) != 0, "[txt] GAGAL kirim fragmen rusak");
        struct fake_dgram *f = g_fakes[0];
        uint8_t sip[4]; uint16_t sport; static uint8_t got[64];
        long n = fake_wait_sent(f, sip, &sport, got, sizeof got, 1500);
        CHECK(n == -1, "[txt] fragmen tag-salah malah meneruskan datagram (%ld byte)", n);
        printf("[txt] fragmen tag-salah dibuang diam-diam: OK\n");
    }
    /* (b) upstream 100 byte -> reassembly -> terkirim utuh ke 8.8.8.8:53. */
    {
        static uint8_t data[100];
        for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 7 + 3);
        uint16_t drain_base_b = mc->next_dgram_id; /* 3 fragmen + 1 query raw */
        int total = send_datagram_up(mc, sv, 0x1000, ip8888, 53, 18081, data, sizeof data, 45, NULL, 0, -1);
        CHECK(total == 3, "[txt] upstream 100 byte -> %d fragmen (harap 3)", total);
        struct fake_dgram *f = g_fakes[0];
        uint8_t sip[4]; uint16_t sport; static uint8_t got[4096];
        long n = fake_wait_sent(f, sip, &sport, got, sizeof got, 5000);
        CHECK(n == 100 && memcmp(sip, ip8888, 4) == 0 && sport == 53 && memcmp(got, data, 100) == 0,
              "[txt] upstream 100 byte tidak sampai utuh (n=%ld)", n);
        printf("[txt] upstream 100 byte (3 fragmen) -> transport UDP 8.8.8.8:53: OK\n");
        /* 2 fragmen dalam SATU query: datagram 60 byte ke 1.1.1.1:5353. */
        static uint8_t data2[60];
        for (size_t i = 0; i < sizeof data2; i++) data2[i] = (uint8_t)(i * 11 + 5);
        static uint8_t fr[4][512]; static size_t fl[4];
        int t2 = make_frags(mc, 0x1001, ip1111, 5353, 18081, data2, sizeof data2, 45, fr, fl);
        CHECK(t2 == 2, "[txt] setup 2-fragmen-dalam-1-query");
        uint8_t payload[1024]; size_t o = 0;
        memcpy(payload + o, mc->cid.id, 8); o += 8;
        payload[o++] = 224 + 3; payload[o++] = 0xA0; payload[o++] = 0xA1; payload[o++] = 0xA2;
        payload[o++] = (uint8_t)fl[0]; memcpy(payload + o, fr[0], fl[0]); o += fl[0];
        payload[o++] = (uint8_t)fl[1]; memcpy(payload + o, fr[1], fl[1]); o += fl[1];
        CHECK(send_dgram_raw(mc, sv, payload, o) != 0, "[txt] GAGAL kirim 2 fragmen dalam 1 query");
        n = fake_wait_sent(f, sip, &sport, got, sizeof got, 5000);
        CHECK(n == 60 && memcmp(sip, ip1111, 4) == 0 && sport == 5353 && memcmp(got, data2, 60) == 0,
              "[txt] 2 fragmen dalam 1 query tidak sampai utuh (n=%ld)", n);
        printf("[txt] 2 fragmen dalam 1 query diproses berurutan: OK\n");
        /* Kuras respons query (b) supaya tidak ada record datagram basi
         * yang memakan fragmen downstream di fase (c). */
        CHECK(drain_dgram_ids(mc, drain_base_b, 4) == 0,
              "[txt] GAGAL menguras respons query (b)");
    }
    /* (c) downstream 100 byte: balasan tiruan -> poll -> fragmen terenkripsi. */
    {
        static uint8_t reply[100];
        for (size_t i = 0; i < sizeof reply; i++) reply[i] = (uint8_t)(200 - i);
        fake_inject(g_fakes[0], ip8888, 53, reply, sizeof reply);
        static uint8_t out[4096];
        int nresp = -1;
        int rc = collect_down(mc, sv, ip8888, 53, 18081, out, sizeof out, 5000, &nresp);
        CHECK(rc == 0 && memcmp(out, reply, sizeof reply) == 0,
              "[txt] downstream 100 byte tidak kembali utuh (rc=%d)", rc);
        CHECK(nresp == 1, "[txt] downstream 100 byte butuh %d respons berisi fragmen (harap 1)", nresp);
        printf("[txt] downstream 100 byte (1 fragmen, 1 respons): OK\n");
    }
    /* (d) datagram + stream TCP bersamaan dalam SATU sesi. */
    {
        struct noise_io_ctx nctx = { mc->noise };
        dnstt_io nio = { &nctx, nw_write, nw_read };
        mc->smux = dnstt_smux_client_new(&nio);
        CHECK(mc->smux != NULL, "[txt] GAGAL buat smux client");
        dnstt_smux_stream *st = mc->smux ? dnstt_smux_open_stream(mc->smux) : NULL;
        CHECK(st != NULL, "[txt] GAGAL buka stream TCP");
        static uint8_t tcpdata[5000], tcpback[5000];
        for (size_t i = 0; i < sizeof tcpdata; i++) tcpdata[i] = (uint8_t)(i * 13 + 5);
        CHECK(st && dnstt_smux_write(st, tcpdata, sizeof tcpdata) == 0, "[txt] GAGAL tulis stream TCP");
        /* selagi echo TCP berjalan, datagram bolak-balik */
        static uint8_t dg[50], dgrep[50];
        for (size_t i = 0; i < sizeof dg; i++) dg[i] = (uint8_t)(i + 77);
        for (size_t i = 0; i < sizeof dgrep; i++) dgrep[i] = (uint8_t)(255 - i);
        int total = send_datagram_up(mc, sv, 0x1002, ip9999, 53, 18081, dg, sizeof dg, 45, NULL, 0, -1);
        CHECK(total == 2, "[txt] (d) upstream datagram");
        uint16_t drain_base_d = mc->next_dgram_id - 2; /* 2 query upstream (d) */
        struct fake_dgram *f = g_fakes[0];
        uint8_t sip[4]; uint16_t sport; static uint8_t got[4096];
        long n = fake_wait_sent(f, sip, &sport, got, sizeof got, 5000);
        CHECK(n == 50 && memcmp(sip, ip9999, 4) == 0 && sport == 53 && memcmp(got, dg, 50) == 0,
              "[txt] (d) upstream datagram tidak sampai (n=%ld)", n);
        /* Kuras respons query upstream (d) sebelum inject — kalau tidak,
         * record basi itu yang memakan fragmen downstream (kasus sama
         * seperti (b) sebelum diperbaiki). */
        CHECK(drain_dgram_ids(mc, drain_base_d, 2) == 0,
              "[txt] (d) GAGAL menguras respons upstream datagram");
        fake_inject(f, ip9999, 53, dgrep, sizeof dgrep);
        static uint8_t out[4096];
        int rc = collect_down(mc, sv, ip9999, 53, 18081, out, sizeof out, 5000, NULL);
        CHECK(rc == 0 && memcmp(out, dgrep, sizeof dgrep) == 0, "[txt] (d) downstream datagram (rc=%d)", rc);
        /* sekarang baca echo TCP-nya */
        size_t gotn = 0;
        uint32_t deadline = 0;
        (void)deadline;
        for (int tries = 0; tries < 200 && gotn < sizeof tcpback; tries++) {
            long r = dnstt_smux_read_some_timeout(st, tcpback + gotn, sizeof tcpback - gotn, 100);
            if (r > 0) gotn += (size_t)r;
        }
        CHECK(gotn == sizeof tcpback && memcmp(tcpback, tcpdata, sizeof tcpdata) == 0,
              "[txt] (d) echo TCP 5000 byte tidak kembali utuh (%zu byte)", gotn);
        printf("[txt] datagram + stream TCP 5000 byte bersamaan (1 sesi): OK\n");
        if (st) dnstt_smux_close_stream(st);
    }
    /* (e) oversize 16385 byte: dibuang utuh, server tidak macet. */
    {
        static uint8_t big[16385];
        for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 3 + 1);
        uint16_t drain_base_e = mc->next_dgram_id; /* 164 oversize + 1 kecil */
        int total = send_datagram_up(mc, sv, 0x2000, ip8844, 53, 18081, big, sizeof big, 100, NULL, 0, -1);
        CHECK(total == 164, "[txt] oversize -> %d fragmen (harap 164)", total);
        struct fake_dgram *f = g_fakes[0];
        uint8_t sip[4]; uint16_t sport; static uint8_t got[4096];
        long n = fake_wait_sent(f, sip, &sport, got, sizeof got, 2000);
        CHECK(n == -1, "[txt] oversize 16385 byte malah terkirim (%ld byte)", n);
        /* server tetap responsif: datagram kecil sesudahnya jalan */
        static uint8_t small[20];
        for (int i = 0; i < 20; i++) small[i] = (uint8_t)(i + 9);
        total = send_datagram_up(mc, sv, 0x2001, ip8844, 53, 18081, small, sizeof small, 45, NULL, 0, -1);
        n = fake_wait_sent(f, sip, &sport, got, sizeof got, 5000);
        CHECK(n == 20 && memcmp(got, small, 20) == 0, "[txt] server macet sesudah oversize (n=%ld)", n);
        printf("[txt] oversize 16385 byte dibuang, server tetap jalan: OK\n");
        /* Kuras semua respons query (e): 164 oversize + 1 kecil. */
        CHECK(drain_dgram_ids(mc, drain_base_e, 165) == 0,
              "[txt] GAGAL menguras respons query (e)");
    }
    /* (i) uplink 1350 byte: 30 fragmen tidak urut + 1 hilang -> tidak
     * lengkap; sesudah 6 dtk (expire 5 dtk) fragmen hilang itu TIDAK
     * melengkapi lagi; kirim ulang lengkap -> sampai utuh. */
    {
        static uint8_t data[1350];
        for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 5 + 2);
        int order[30];
        for (int i = 0; i < 30; i++) order[i] = (i % 2 == 0) ? 29 - i / 2 : 14 - i / 2;
        /* order: 29,14,28,13,...,16,1,15,0 — acak, tanpa idx 15 (skip) */
        uint16_t drain_base_i1 = mc->next_dgram_id; /* 29 terkirim (skip 1) */
        int total = send_datagram_up(mc, sv, 0x3000, ip8888, 53, 18081, data, sizeof data, 45, order, 30, 15);
        CHECK(total == 30, "[txt] 1350 byte -> %d fragmen (harap 30)", total);
        struct fake_dgram *f = g_fakes[0];
        uint8_t sip[4]; uint16_t sport; static uint8_t got[4096];
        long n = fake_wait_sent(f, sip, &sport, got, sizeof got, 2000);
        CHECK(n == -1, "[txt] 1350 byte tak lengkap malah terkirim (%ld byte)", n);
        printf("[txt] 1350 byte tak lengkap (1 fragmen hilang) tidak terkirim: OK, tunggu expire 6 dtk...\n");
        fflush(stdout);
        sleep(6);
        /* fragmen hilang datang terlambat: slot sudah expire -> tidak lengkap */
        static uint8_t fr[32][512]; static size_t fl[32];
        int t1 = make_frags(mc, 0x3000, ip8888, 53, 18081, data, sizeof data, 45, fr, fl);
        CHECK(t1 == 30, "[txt] setup fragmen terlambat");
        uint16_t drain_base_i2 = mc->next_dgram_id; /* 1 fragmen terlambat */
        CHECK(send_dgram_frag(mc, sv, fr[15], fl[15]) != 0, "[txt] GAGAL kirim fragmen terlambat");
        n = fake_wait_sent(f, sip, &sport, got, sizeof got, 2000);
        CHECK(n == -1, "[txt] fragmen terlambat sesudah expire malah melengkapi (%ld byte)", n);
        /* kirim ulang lengkap, berurutan -> sampai utuh */
        uint16_t drain_base_i3 = mc->next_dgram_id; /* 30 fragmen kirim ulang */
        total = send_datagram_up(mc, sv, 0x3000, ip8888, 53, 18081, data, sizeof data, 45, NULL, 0, -1);
        n = fake_wait_sent(f, sip, &sport, got, sizeof got, 5000);
        CHECK(n == 1350 && memcmp(got, data, 1350) == 0,
              "[txt] 1350 byte kirim ulang tidak sampai utuh (n=%ld)", n);
        printf("[txt] 1350 byte: expire bersih + kirim ulang utuh: OK\n");
        /* Kuras semua respons query (i) sebelum fase (h) meng-inject. */
        CHECK(drain_dgram_ids(mc, drain_base_i1, 29) == 0,
              "[txt] GAGAL menguras respons burst (i)");
        CHECK(drain_dgram_ids(mc, drain_base_i2, 1) == 0,
              "[txt] GAGAL menguras respons fragmen terlambat (i)");
        CHECK(drain_dgram_ids(mc, drain_base_i3, 30) == 0,
              "[txt] GAGAL menguras respons kirim ulang (i)");
    }
    /* (h) downlink 1200 byte (QUIC) mode TXT EDNS 4096: 3 fragmen
     * (plafon 512) dalam 1 respons. */
    {
        static uint8_t reply[1200];
        for (size_t i = 0; i < sizeof reply; i++) reply[i] = (uint8_t)(i * 17 + 4);
        fake_inject(g_fakes[0], ip8888, 53, reply, sizeof reply);
        static uint8_t out[4096];
        int nresp = -1;
        int rc = collect_down(mc, sv, ip8888, 53, 18081, out, sizeof out, 10000, &nresp);
        CHECK(rc == 0 && memcmp(out, reply, sizeof reply) == 0,
              "[txt] downlink 1200 byte tidak kembali utuh (rc=%d)", rc);
        size_t mp = dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_TXT, 4096);
        size_t nf = (1200 + mp - 1) / mp;
        CHECK(nf == 3, "[txt] 1200 byte TXT -> %zu fragmen (harap 3)", nf);
        CHECK(nresp == 1, "[txt] 1200 byte TXT tiba dalam %d respons (harap 1)", nresp);
        printf("[txt] downlink 1200 byte TXT: %zu fragmen dalam %d respons: OK\n", nf, nresp);
    }
    if (fails) { printf("[txt] ADA YANG GAGAL\n"); return 1; }
    printf("[txt] SEMUA TES DATAGRAM TXT LULUS\n");
    return 0;
}

/* ================= anak AAAA: downlink 1200 byte ================= */
static int run_aaaa_child(const uint8_t priv[32], const uint8_t pub[32]) {
    static struct env e;
    if (env_setup(&e, priv, pub, DNSTT_MODE_AAAA) != 0) { printf("[aaaa] GAGAL setup/handshake\n"); return 1; }
    printf("[aaaa] handshake client <-> server: OK\n");
    struct mini_client *mc = &e.mc;
    dnstt_server *sv = e.sv;
    uint8_t ip8888[4] = { 8, 8, 8, 8 };
    /* upstream kecil dulu (sanity + isi peta peer) */
    static uint8_t dg[50];
    for (size_t i = 0; i < sizeof dg; i++) dg[i] = (uint8_t)(i + 3);
    uint16_t drain_base_aaaa = mc->next_dgram_id; /* 2 fragmen sanity */
    int total = send_datagram_up(mc, sv, 0x4000, ip8888, 53, 18081, dg, sizeof dg, 45, NULL, 0, -1);
    CHECK(total == 2, "[aaaa] upstream sanity");
    struct fake_dgram *f = g_fakes[0];
    uint8_t sip[4]; uint16_t sport; static uint8_t got[4096];
    long n = fake_wait_sent(f, sip, &sport, got, sizeof got, 5000);
    CHECK(n == 50 && memcmp(got, dg, 50) == 0, "[aaaa] upstream sanity tidak sampai (n=%ld)", n);
    CHECK(drain_dgram_ids(mc, drain_base_aaaa, 2) == 0,
          "[aaaa] GAGAL menguras respons upstream sanity");
    /* downlink 1200 byte EDNS 4096: 3 fragmen (plafon 512),
     * harus tiba dalam <=2 respons */
    static uint8_t reply[1200];
    for (size_t i = 0; i < sizeof reply; i++) reply[i] = (uint8_t)(i * 19 + 7);
    fake_inject(f, ip8888, 53, reply, sizeof reply);
    static uint8_t out[4096];
    int nresp = -1;
    int rc = collect_down(mc, sv, ip8888, 53, 18081, out, sizeof out, 10000, &nresp);
    CHECK(rc == 0 && memcmp(out, reply, sizeof reply) == 0,
          "[aaaa] downlink 1200 byte tidak kembali utuh (rc=%d)", rc);
    size_t mp = dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AAAA, 4096);
    size_t nf = (1200 + mp - 1) / mp;
    CHECK(nf == 3, "[aaaa] 1200 byte AAAA -> %zu fragmen (harap 3)", nf);
    CHECK(nresp >= 1 && nresp <= 2, "[aaaa] 1200 byte AAAA tiba dalam %d respons (harap 1-2)", nresp);
    printf("[aaaa] downlink 1200 byte AAAA: %zu fragmen dalam %d respons: OK\n", nf, nresp);
    /* (j) balasan ukuran TURN 300 byte = SATU fragmen downstream
     * (dulu 4 fragmen pada budget lantai 512) + counter downstream:
     * balasan dari peer tak dikenal terhitung tak-dikenal, balasan
     * sah terhitung diterima/antre/ke-client tepat 1 fragmen. */
    {
        uint64_t rx0, un0, qu0, tc0, dr0;
        CHECK(dnstt_server_dgram_down_stats(sv, mc->cid.id,
                                            &rx0, &un0, &qu0, &tc0, &dr0) == 0,
              "[aaaa] counter downstream tidak ketemu sesi");
        uint8_t ip9999[4] = { 9, 9, 9, 9 };
        static uint8_t junk[40];
        memset(junk, 0x5A, sizeof junk);
        fake_inject(f, ip9999, 3478, junk, sizeof junk);
        uint64_t rx1 = rx0, un1 = un0, qu1 = qu0, tc1 = tc0, dr1 = dr0;
        for (int tries = 0; tries < 100 && un1 == un0; tries++) {
            struct timespec ts = { 0, 20 * 1000 * 1000 };
            nanosleep(&ts, NULL);
            dnstt_server_dgram_down_stats(sv, mc->cid.id,
                                          &rx1, &un1, &qu1, &tc1, &dr1);
        }
        CHECK(un1 == un0 + 1 && rx1 == rx0 + 1,
              "[aaaa] balasan tak-dikenal tidak terhitung (rx %llu->%llu, tak-dikenal %llu->%llu)",
              (unsigned long long)rx0, (unsigned long long)rx1,
              (unsigned long long)un0, (unsigned long long)un1);
        static uint8_t turn[300];
        for (size_t i = 0; i < sizeof turn; i++) turn[i] = (uint8_t)(i * 29 + 11);
        fake_inject(f, ip8888, 53, turn, sizeof turn);
        static uint8_t tout[4096];
        int tnresp = -1;
        int trc = collect_down(mc, sv, ip8888, 53, 18081,
                               tout, sizeof tout, 10000, &tnresp);
        CHECK(trc == 0 && memcmp(tout, turn, sizeof turn) == 0,
              "[aaaa] balasan TURN 300 byte tidak kembali utuh (rc=%d)", trc);
        uint64_t rx2, un2, qu2, tc2, dr2;
        CHECK(dnstt_server_dgram_down_stats(sv, mc->cid.id,
                                            &rx2, &un2, &qu2, &tc2, &dr2) == 0,
              "[aaaa] counter downstream hilang sesudah TURN");
        CHECK(rx2 == rx1 + 1 && qu2 == qu1 + 1 && tc2 == tc1 + 1 && un2 == un1,
              "[aaaa] TURN 300 byte bukan 1 fragmen (rx +%llu, antre +%llu, ke-client +%llu)",
              (unsigned long long)(rx2 - rx1),
              (unsigned long long)(qu2 - qu1),
              (unsigned long long)(tc2 - tc1));
        printf("[aaaa] balasan TURN 300 byte: 1 fragmen, counter tak-dikenal+antre+ke-client: OK\n");
    }
    /* (l) STASH-SKIP + (k) CLAMP + (m) counter kelas khusus.
     * Urutan: stash-skip dulu selagi plaintext masih 512 (EDNS
     * 4096), lalu clamp; poll 1024 di (l) sekaligus mengisi
     * jendela minimum buat (k). */
    {
        uint8_t wire[8192];
        /* (l) fragmen besar 500 byte (cost 537) di depan, kecil
         * 100 byte (cost 137) di belakangnya. Poll clamp 1024
         * (budget AAAA 390): yang besar dilewati, yang kecil
         * dikemas; poll 4096 berikutnya mengantar yang besar. */
        static uint8_t big[500], small[100];
        for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 13 + 5);
        for (size_t i = 0; i < sizeof small; i++) small[i] = (uint8_t)(i * 7 + 2);
        uint64_t rx0, un0, qu0, tc0, dr0;
        CHECK(dnstt_server_dgram_down_stats(sv, mc->cid.id,
                                            &rx0, &un0, &qu0, &tc0, &dr0) == 0,
              "[aaaa] counter sebelum stash-skip tidak ketemu");
        fake_inject(f, ip8888, 53, big, sizeof big);
        fake_inject(f, ip8888, 53, small, sizeof small);
        uint64_t qu1 = qu0;
        for (int tries = 0; tries < 100 && qu1 < qu0 + 2; tries++) {
            struct timespec ts = { 0, 20 * 1000 * 1000 };
            nanosleep(&ts, NULL);
            uint64_t a, b, c, d;
            dnstt_server_dgram_down_stats(sv, mc->cid.id, &a, &b, &qu1, &c, &d);
        }
        CHECK(qu1 == qu0 + 2, "[aaaa] stash-skip: 2 fragmen tidak antre (antre +%llu)",
              (unsigned long long)(qu1 - qu0));
        uint16_t pid = send_dgram_poll_edns(mc, sv, 1024);
        int w = wait_dgram_resp(mc, pid, wire, sizeof wire, 5000);
        CHECK(w > 0 && w <= 1024,
              "[aaaa] stash-skip: respons clamp %d byte (harap 0<w<=1024)", w);
        struct fragbag bag;
        int nf = w > 0 ? extract_frags(mc, wire, (size_t)w, &bag) : -1;
        CHECK(nf == 1, "[aaaa] stash-skip: respons clamp berisi %d fragmen (harap 1 kecil)", nf);
        if (nf == 1) {
            uint32_t did; uint8_t fi, ft; uint8_t pip[4]; uint16_t pp, ap;
            uint8_t plain[1024];
            long pl = dnstt_dgram_decrypt(mc->down, bag.data[0], bag.len[0],
                                          &did, &fi, &ft, pip, &pp, &ap,
                                          plain, sizeof plain);
            CHECK(pl == (long)sizeof small && ft == 1 &&
                  memcmp(plain, small, sizeof small) == 0,
                  "[aaaa] stash-skip: fragmen yang dikemas bukan yang kecil (pl=%ld ft=%u)",
                  pl, ft);
        }
        static uint8_t bout[4096];
        int bnresp = -1;
        int brc = collect_down(mc, sv, ip8888, 53, 18081,
                               bout, sizeof bout, 10000, &bnresp);
        CHECK(brc == 0 && memcmp(bout, big, sizeof big) == 0,
              "[aaaa] stash-skip: fragmen besar tidak terkirim sesudahnya (rc=%d)", brc);
        printf("[aaaa] stash-skip: kecil dikemas duluan di budget clamp, besar menyusul: OK\n");
    }
    {
        /* (k) CLAMP: query 1232 lalu 1024 (resolver menulis ulang
         * OPT sebagian query). Fragmen berikutnya mengikuti
         * minimum jendela (1024 -> plaintext maks 353), BUKAN
         * query terakhir: balasan 400 byte = 2 fragmen, balasan
         * 300 byte tetap 1 fragmen. */
        CHECK(dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AAAA, 1024) == 353,
              "[aaaa] plaintext maks AAAA@1024 = %zu (harap 353)",
              dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AAAA, 1024));
        CHECK(dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AAAA, 1232) == 458,
              "[aaaa] plaintext maks AAAA@1232 = %zu (harap 458)",
              dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_AAAA, 1232));
        uint8_t wire[8192];
        uint16_t id1 = send_dgram_poll_edns(mc, sv, 1232);
        CHECK(wait_dgram_resp(mc, id1, wire, sizeof wire, 5000) > 0,
              "[aaaa] clamp: respons poll 1232 tidak datang");
        uint16_t id2 = send_dgram_poll_edns(mc, sv, 1024);
        CHECK(wait_dgram_resp(mc, id2, wire, sizeof wire, 5000) > 0,
              "[aaaa] clamp: respons poll 1024 tidak datang");
        /* Query terakhir 1232 lagi: minimum jendela tetap 1024. */
        uint16_t id3 = send_dgram_poll_edns(mc, sv, 1232);
        CHECK(wait_dgram_resp(mc, id3, wire, sizeof wire, 5000) > 0,
              "[aaaa] clamp: respons poll 1232 kedua tidak datang");
        static uint8_t r400[400], r300[300], out[4096];
        for (size_t i = 0; i < sizeof r400; i++) r400[i] = (uint8_t)(i * 11 + 3);
        for (size_t i = 0; i < sizeof r300; i++) r300[i] = (uint8_t)(i * 17 + 6);
        uint64_t rx0, un0, qu0, tc0, dr0, rx1, un1, qu1, tc1, dr1;
        dnstt_server_dgram_down_stats(sv, mc->cid.id, &rx0, &un0, &qu0, &tc0, &dr0);
        fake_inject(f, ip8888, 53, r400, sizeof r400);
        int nresp = -1;
        int rc = collect_down(mc, sv, ip8888, 53, 18081, out, sizeof out,
                              10000, &nresp);
        CHECK(rc == 0 && memcmp(out, r400, sizeof r400) == 0,
              "[aaaa] clamp: balasan 400 byte tidak utuh (rc=%d)", rc);
        dnstt_server_dgram_down_stats(sv, mc->cid.id, &rx1, &un1, &qu1, &tc1, &dr1);
        CHECK(qu1 == qu0 + 2,
              "[aaaa] clamp: 400 byte jadi %llu fragmen (harap 2 @plaintext 353)",
              (unsigned long long)(qu1 - qu0));
        fake_inject(f, ip8888, 53, r300, sizeof r300);
        rc = collect_down(mc, sv, ip8888, 53, 18081, out, sizeof out,
                          10000, &nresp);
        CHECK(rc == 0 && memcmp(out, r300, sizeof r300) == 0,
              "[aaaa] clamp: balasan 300 byte tidak utuh (rc=%d)", rc);
        dnstt_server_dgram_down_stats(sv, mc->cid.id, &rx1, &un1, &qu1, &tc1, &dr1);
        CHECK(qu1 == qu0 + 3,
              "[aaaa] clamp: 300 byte bukan 1 fragmen (antre total +%llu)",
              (unsigned long long)(qu1 - qu0));
        printf("[aaaa] clamp 1232->1024: 400 byte=2 fragmen, 300 byte=1 fragmen: OK\n");
    }
    {
        /* (m) Laporan counter kelas khusus dicegat: tidak sampai
         * transport UDP (fake_wait_sent harus timeout). */
        uint8_t plain[DNSTT_DGRAM_COUNTER_LEN];
        plain[0] = DNSTT_DGRAM_COUNTER_MAGIC0;
        plain[1] = DNSTT_DGRAM_COUNTER_MAGIC1;
        plain[2] = DNSTT_DGRAM_COUNTER_MAGIC2;
        plain[3] = DNSTT_DGRAM_COUNTER_MAGIC3;
        uint64_t v[3] = {7, 2, 1};
        for (int i = 0; i < 3; i++)
            for (int j = 0; j < 8; j++)
                plain[4 + i * 8 + j] = (uint8_t)(v[i] >> (56 - 8 * j));
        uint8_t zero_ip[4] = {0, 0, 0, 0};
        static uint8_t frags[4][512]; static size_t flen[4];
        int total = make_frags(mc, 0xC001, zero_ip, 0, 0, plain,
                               sizeof plain, 45, frags, flen);
        CHECK(total == 1, "[aaaa] counter: setup fragmen");
        uint16_t base = mc->next_dgram_id;
        CHECK(send_dgram_frag(mc, sv, frags[0], flen[0]) != 0,
              "[aaaa] counter: kirim gagal");
        CHECK(drain_dgram_ids(mc, base, 1) == 0,
              "[aaaa] counter: respons tidak datang");
        uint8_t sip[4]; uint16_t sport; static uint8_t got[64];
        long n = fake_wait_sent(f, sip, &sport, got, sizeof got, 700);
        CHECK(n == -1, "[aaaa] counter: laporan DITERUSKAN ke transport (%ld byte)", n);
        printf("[aaaa] laporan counter kelas khusus dicegat server: OK\n");
    }
    /* Tunggu respons kosong (fluktuasi #68): antrean downstream sudah
     * kosong — poll ini harus dijawab kosong sesudah
     * MAX_RESPONSE_DELAY_MS (150 ms), bukan 400 ms seperti dulu.
     * Syarat pengukuran bersih: poll KCP berkala mini_client
     * (mc_poll_main, tiap 100 ms) HARUS dimatikan dulu — kalau tidak,
     * tiap kueri baru memotong tunggu lewat rq_nonempty dan respons
     * datang ~100 ms berapapun delay-nya (terbukti: tes timing versi
     * pertama lulus juga di kode lama 400 ms). Karena mc_recv_main
     * ikut berhenti saat dead=1, respons dibaca langsung dari antrean
     * mentah q_s2c (bukan dgram_resp) sesudah recv_thread di-join.
     * Tidur 600 ms sesudah dead=1 membiarkan poll terakhir mengalir
     * habis lewat server (tunggunya sendiri sampai 400 ms di kode
     * lama), supaya antrean record kosong saat poll ukur dikirim.
     * Batas 300 ms: kode lama (~400 ms) GAGAL, kode baru (~150 ms)
     * lulus dengan margin ~2x. Batas bawah 100 ms memastikan
     * tunggunya benar-benar terjadi. */
    {
        mc->dead = 1;
        pthread_join(mc->recv_thread, NULL);
        struct timespec dts = { 0, 600 * 1000 * 1000 };
        nanosleep(&dts, NULL);
        static uint8_t wresp[8192];
        uint32_t t0 = dnstt_now_ms();
        uint16_t pid = send_dgram_poll(mc, sv);
        CHECK(pid != 0, "[aaaa] poll tunggu-kosong gagal dikirim");
        int wn = -1;
        uint32_t tstart = dnstt_now_ms();
        while ((int32_t)(dnstt_now_ms() - tstart) < 5000) {
            int remain = 5000 - (int)(dnstt_now_ms() - tstart);
            int chunk = remain > 500 ? 500 : remain;
            int n = wq_pop(mc->q_s2c, wresp, sizeof wresp, chunk);
            if (n <= 0) continue;
            uint16_t id = (uint16_t)((wresp[0] << 8) | wresp[1]);
            if (id != pid) continue;   /* respons lain (poll KCP terakhir): lewati */
            wn = n;
            break;
        }
        uint32_t el = dnstt_now_ms() - t0;
        CHECK(wn >= 0, "[aaaa] respons poll tunggu-kosong tidak datang");
        CHECK(el >= 100 && el < 300, "[aaaa] poll kosong dijawab dalam %u ms (harap 100-300)", el);
        printf("[aaaa] poll kosong dijawab dalam %u ms: OK\n", el);
    }
    if (fails) { printf("[aaaa] ADA YANG GAGAL\n"); return 1; }
    printf("[aaaa] SEMUA TES DATAGRAM AAAA LULUS\n");
    return 0;
}

/* ================= anak A: downlink 1200 byte (batas mode A) ================= */
static int run_a_child(const uint8_t priv[32], const uint8_t pub[32]) {
    static struct env e;
    if (env_setup(&e, priv, pub, DNSTT_MODE_A) != 0) { printf("[a] GAGAL setup/handshake\n"); return 1; }
    printf("[a] handshake client <-> server: OK\n");
    struct mini_client *mc = &e.mc;
    dnstt_server *sv = e.sv;
    uint8_t ip8888[4] = { 8, 8, 8, 8 };
    static uint8_t dg[50];
    for (size_t i = 0; i < sizeof dg; i++) dg[i] = (uint8_t)(i + 3);
    uint16_t drain_base_a = mc->next_dgram_id; /* 2 fragmen sanity */
    int total = send_datagram_up(mc, sv, 0x5000, ip8888, 53, 18081, dg, sizeof dg, 45, NULL, 0, -1);
    CHECK(total == 2, "[a] upstream sanity");
    struct fake_dgram *f = g_fakes[0];
    uint8_t sip[4]; uint16_t sport; static uint8_t got[4096];
    long n = fake_wait_sent(f, sip, &sport, got, sizeof got, 5000);
    CHECK(n == 50 && memcmp(got, dg, 50) == 0, "[a] upstream sanity tidak sampai (n=%ld)", n);
    CHECK(drain_dgram_ids(mc, drain_base_a, 2) == 0,
          "[a] GAGAL menguras respons upstream sanity");
    /* downlink 1200 byte mode A EDNS 4096: budget mengikuti
     * kapasitas aktual (plafon 512) = 3 fragmen. Pada EDNS lantai
     * 512 mode A tetap mungil (5 byte/fragmen) — itu batasan lama
     * yang tetap berlaku di jalur EDNS kecil. */
    static uint8_t reply[1200];
    for (size_t i = 0; i < sizeof reply; i++) reply[i] = (uint8_t)(i * 23 + 9);
    fake_inject(f, ip8888, 53, reply, sizeof reply);
    static uint8_t out[4096];
    int nresp = -1;
    int rc = collect_down(mc, sv, ip8888, 53, 18081, out, sizeof out, 60000, &nresp);
    CHECK(rc == 0 && memcmp(out, reply, sizeof reply) == 0,
          "[a] downlink 1200 byte tidak kembali utuh (rc=%d)", rc);
    size_t mp = dnstt_dgram_max_plaintext_down_limit(DNSTT_MODE_A, 4096);
    size_t nf = (1200 + mp - 1) / mp;
    CHECK(nf == 3, "[a] 1200 byte A -> %zu fragmen (harap 3)", nf);
    printf("[a] downlink 1200 byte mode A: %zu fragmen dalam %d respons\n", nf, nresp);
    if (fails) { printf("[a] ADA YANG GAGAL\n"); return 1; }
    printf("[a] SEMUA TES DATAGRAM A LULUS\n");
    return 0;
}

/* ================= anak keamanan egress tahap 2 ================= */
static int run_security_child(const uint8_t priv[32], const uint8_t pub[32]) {
    static struct env e;
    if (env_setup(&e, priv, pub, DNSTT_MODE_TXT) != 0) { printf("[aman] GAGAL setup/handshake\n"); return 1; }
    printf("[aman] handshake client <-> server: OK\n");
    struct mini_client *mc = &e.mc;
    dnstt_server *sv = e.sv;
    /* Poll pertama membuat state datagram (lazy) + transport palsu. */
    {
        uint16_t id = send_dgram_poll(mc, sv);
        uint8_t wire[8192];
        CHECK(id != 0 && wait_dgram_resp(mc, id, wire, sizeof wire, 3000) > 0,
              "[aman] poll pertama gagal");
        CHECK(g_nfakes == 1, "[aman] transport palsu tidak dibuat (%d)", g_nfakes);
    }
    struct fake_dgram *f = g_fakes[0];
    uint8_t sip[4]; uint16_t sport; static uint8_t got[4096];
    /* (n1) tujuan terblokir: tidak sampai transport, terhitung. */
    {
        static const struct { uint8_t ip[4]; uint16_t port; } bad[] = {
            {{127,0,0,1},53}, {{10,0,0,1},12345}, {{192,168,1,1},53},
            {{172,16,0,1},3478}, {{169,254,1,1},53}, {{100,64,0,1},53},
            {{0,0,0,0},12345}, {{224,0,0,251},5353},
            {{255,255,255,255},53}, {{240,0,0,1},53},
            {{192,0,2,1},53}, {{8,8,8,8},0}
        };
        uint64_t sent0, blk0, rate0, sent1, blk1, rate1;
        CHECK(dnstt_server_dgram_egress_stats(sv, mc->cid.id, &sent0, &blk0, &rate0) == 0,
              "[aman] counter egress awal tidak ketemu");
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            int total = send_datagram_up(mc, sv, 0x6000 + (uint32_t)i,
                                         bad[i].ip, bad[i].port, 40001,
                                         (const uint8_t *)"blokir", 6, 45,
                                         NULL, 0, -1);
            CHECK(total == 1, "[aman] setup datagram terblokir %zu", i);
        }
        long n = fake_wait_sent(f, sip, &sport, got, sizeof got, 700);
        CHECK(n == -1, "[aman] tujuan terblokir DITERUSKAN ke transport (%u.%u.%u.%u:%u %ld byte)",
              sip[0], sip[1], sip[2], sip[3], sport, n);
        CHECK(dnstt_server_dgram_egress_stats(sv, mc->cid.id, &sent1, &blk1, &rate1) == 0,
              "[aman] counter egress sesudah blokir tidak ketemu");
        CHECK(sent1 == sent0 && blk1 == blk0 + sizeof bad / sizeof bad[0],
              "[aman] counter blokir salah: terkirim %llu->%llu blokir %llu->%llu",
              (unsigned long long)sent0, (unsigned long long)sent1,
              (unsigned long long)blk0, (unsigned long long)blk1);
        printf("[aman] %zu tujuan terblokir dibuang + terhitung: OK\n",
               sizeof bad / sizeof bad[0]);
    }
    /* (n2) port acak publik lolos utuh. */
    {
        uint8_t ip[4] = { 45, 33, 32, 156 };
        int total = send_datagram_up(mc, sv, 0x6100, ip, 51820, 40001,
                                     (const uint8_t *)"port-acak", 9, 45,
                                     NULL, 0, -1);
        CHECK(total == 1, "[aman] setup port acak");
        long n = fake_wait_sent(f, sip, &sport, got, sizeof got, 5000);
        CHECK(n == 9 && memcmp(sip, ip, 4) == 0 && sport == 51820 &&
              memcmp(got, "port-acak", 9) == 0,
              "[aman] port acak publik tidak lolos (n=%ld %u.%u.%u.%u:%u)",
              n, sip[0], sip[1], sip[2], sip[3], sport);
        printf("[aman] port acak publik 51820 lolos: OK\n");
    }
    /* (n3) banjir datagram kecil: burst bucket 450, laju 300/dtk.
     * Kirim 900 dengan jeda 1 ms (isi ulang selama banjir ~270
     * token): sebagian HARUS dibuang rate-limit + terhitung,
     * sebagian tetap terkirim. Sesudah jeda 1,2 dtk token terisi
     * dan datagram berikutnya lolos lagi. */
    {
        uint8_t ip[4] = { 8, 8, 8, 8 };
        uint64_t sent0, blk0, rate0, sent1, blk1, rate1;
        CHECK(dnstt_server_dgram_egress_stats(sv, mc->cid.id, &sent0, &blk0, &rate0) == 0,
              "[aman] counter sebelum banjir tidak ketemu");
        for (int i = 0; i < 900; i++) {
            static uint8_t frags[2][512]; static size_t flen[2];
            int total = make_frags(mc, 0x7000 + (uint32_t)i, ip, 12345, 40001,
                                   (const uint8_t *)"banjir", 6, 45, frags, flen);
            if (total != 1 || send_dgram_frag(mc, sv, frags[0], flen[0]) == 0) {
                CHECK(0, "[aman] kirim banjir %d gagal", i);
                break;
            }
            struct timespec ts = { 0, 1000 * 1000 };
            nanosleep(&ts, NULL);
        }
        CHECK(dnstt_server_dgram_egress_stats(sv, mc->cid.id, &sent1, &blk1, &rate1) == 0,
              "[aman] counter sesudah banjir tidak ketemu");
        printf("[aman] banjir 900: terkirim +%llu, kena batas +%llu\n",
               (unsigned long long)(sent1 - sent0),
               (unsigned long long)(rate1 - rate0));
        CHECK(rate1 > rate0, "[aman] banjir tidak kena rate-limit sama sekali");
        CHECK(sent1 > sent0 && sent1 - sent0 < 900,
              "[aman] banjir terkirim semua (%llu) atau tidak ada yang terkirim",
              (unsigned long long)(sent1 - sent0));
        /* Kuras antrean palsu (64) supaya datagram pulih terlihat. */
        while (fake_wait_sent(f, sip, &sport, got, sizeof got, 50) >= 0) { }
        struct timespec ts = { 1, 200 * 1000 * 1000 };
        nanosleep(&ts, NULL);
        uint64_t sent2, blk2, rate2;
        dnstt_server_dgram_egress_stats(sv, mc->cid.id, &sent2, &blk2, &rate2);
        int total = send_datagram_up(mc, sv, 0x7FFF, ip, 12345, 40001,
                                     (const uint8_t *)"pulih", 5, 45,
                                     NULL, 0, -1);
        CHECK(total == 1, "[aman] setup datagram pulih");
        long n = fake_wait_sent(f, sip, &sport, got, sizeof got, 5000);
        CHECK(n == 5 && memcmp(got, "pulih", 5) == 0,
              "[aman] datagram sesudah jeda tidak pulih (n=%ld)", n);
        printf("[aman] rate-limit banjir + pulih sesudah jeda: OK\n");
    }
    if (fails) { printf("[aman] ADA YANG GAGAL\n"); return 1; }
    printf("[aman] SEMUA TES KEAMANAN EGRESS LULUS\n");
    return 0;
}

/* ================= main ================= */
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
    uint8_t priv[32], pub[32];
    unhex("9ef2d8d8a76a79f4c13cd8600ebfe91f9c351daa79363743d3407c2237011262", priv, 32);
    if (dnstt_noise_pubkey_from_privkey(priv, pub) != 0) { printf("GAGAL derive pubkey\n"); return 1; }
    int efd = tcp_listen(19002);
    if (efd < 0) { printf("GAGAL listen echo\n"); return 1; }
    pthread_t et;
    pthread_create(&et, NULL, echo_main, (void *)(long)efd);
    /* Tiap putaran jalan di proses anak sendiri (pola test_server_e2e.c):
     * thread latar sesi tidak berhenti bersih. stderr anak dialihkan ke
     * pipa supaya parent bisa menghitung baris log "begin session":
     * harus tepat 1 per anak (hanya sesi handshake asli — query
     * datagram tidak boleh membuat sesi KCP baru). */
    int (*runs[4])(const uint8_t *, const uint8_t *) = { run_txt_child, run_aaaa_child, run_a_child, run_security_child };
    const char *names[4] = { "txt", "aaaa", "a", "aman" };
    for (int i = 0; i < 4; i++) {
        int pfd[2];
        if (pipe(pfd) != 0) { printf("GAGAL buat pipa log\n"); return 1; }
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            close(pfd[0]);
            dup2(pfd[1], 2);
            close(pfd[1]);
            fails = 0;   /* anak mewarisi counter parent (putaran sebelumnya);
                            * hitungan gagal tiap putaran harus mulai dari 0 */
            int rc = runs[i](priv, pub);
            fflush(stdout);
            _exit(rc);
        }
        g_child_pid = pid;
        close(pfd[1]);
        static char cap[65536];
        size_t cap_len = 0;
        for (;;) {
            if (cap_len >= sizeof cap - 1) break;
            ssize_t r = read(pfd[0], cap + cap_len, sizeof cap - 1 - cap_len);
            if (r <= 0) break;
            /* Cetak live (bukan hanya sesudah EOF) supaya macet terlihat. */
            fwrite(cap + cap_len, 1, (size_t)r, stdout);
            fflush(stdout);
            cap_len += (size_t)r;
        }
        cap[cap_len] = 0;
        close(pfd[0]);
        int status = 0;
        waitpid(pid, &status, 0);
        g_child_pid = 0;
        int n_begin = 0;
        char *p = cap;
        while ((p = strstr(p, "begin session")) != NULL) { n_begin++; p += 13; }
        if (WIFSIGNALED(status)) {
            printf("TES DGRAM SERVER: putaran %s MATI sinyal %d\n", names[i], WTERMSIG(status));
            fails++;
        } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            printf("TES DGRAM SERVER: putaran %s GAGAL (exit %d)\n", names[i],
                   WIFEXITED(status) ? WEXITSTATUS(status) : -1);
            fails++;
        } else if (n_begin != 1) {
            printf("TES DGRAM SERVER: putaran %s: 'begin session' muncul %d kali (harap 1 — query datagram membuat sesi KCP!)\n",
                   names[i], n_begin);
            printf("--- log server putaran %s ---\n%s\n--- akhir log ---\n", names[i], cap);
            fails++;
        } else {
            printf("TES DGRAM SERVER: putaran %s OK (1 sesi KCP saja)\n", names[i]);
        }
    }
    if (fails) { printf("TES DGRAM SERVER: %d GAGAL\n", fails); return 1; }
    printf("SEMUA TES DGRAM SERVER LULUS\n");
    return 0;
}
