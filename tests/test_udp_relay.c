#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
/* Tes relay UDP v2 (EmbengDNS v3):
 * 1. Unit: framing stream [IP][port][len][payload], datagram aplikasi
 *    [IP][port][payload], magic, peta pengirim, predikat tujuan
 *    terblokir + token bucket egress — tanpa soket.
 * 2. E2E pipa (pola test_server_e2e.c): client asli + inti server asli
 *    lewat transport pipa berisi wire DNS asli; transport UDP server
 *    DIPALSUKAN (echo dalam memori) karena sandbox memblokir semua
 *    UDP termasuk loopback. Yang diuji: klasifikasi stream pertama
 *    (magic relay vs fallback TCP v1), framing bolak-balik, frame
 *    rusak menutup stream, TCP sesudah relay tetap jalan, dan timeout
 *    intip (protokol server-bicara-dulu tetap didial).
 * 3. TIDAK diuji di sini (butuh UDP beneran, sandbox memblokir):
 *    soket UDP 127.0.0.1:18081 di main.c, sendto/recvfrom server ke
 *    internet, dan transport soket/app beneran. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <time.h>
#include "../src/dnstt_session.h"
#include "../src/dnstt_server.h"
#include "../src/dnstt_noise.h"
#include "../src/dnstt_udp_relay.h"

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("GAGAL: " __VA_ARGS__); printf("\n"); fails++; } \
} while (0)

/* ================= unit: framing & datagram & peta ================= */
static void test_unit(void) {
    printf("== unit framing/datagram/magic/peta ==\n");
    /* magic */
    CHECK(dnstt_udp_relay_magic_is(dnstt_udp_relay_magic, 5) == 1, "magic asli tidak dikenali");
    uint8_t badm[5] = { 'E', 'M', 'B', 'U', 0x02 };
    CHECK(dnstt_udp_relay_magic_is(badm, 5) == 0, "magic versi lain lolos");
    CHECK(dnstt_udp_relay_magic_is(dnstt_udp_relay_magic, 4) == 0, "magic pendek lolos");
    /* frame round-trip: kosong, kecil, 4096 (DNS), maks 16384 */
    static uint8_t frame[8 + DNSTT_UDP_RELAY_MAX_PAYLOAD];
    static uint8_t pay[DNSTT_UDP_RELAY_MAX_PAYLOAD];
    for (size_t i = 0; i < sizeof pay; i++) pay[i] = (uint8_t)(i * 7 + 3);
    const size_t lens[4] = { 0, 1, 4096, DNSTT_UDP_RELAY_MAX_PAYLOAD };
    uint8_t ip[4] = { 8, 8, 4, 4 };
    for (int k = 0; k < 4; k++) {
        long n = dnstt_udp_frame_encode(ip, 5353, pay, lens[k], frame, sizeof frame);
        CHECK(n == (long)(8 + lens[k]), "frame encode len %zu -> %ld", lens[k], n);
        uint8_t dip[4]; uint16_t dport, dlen;
        CHECK(dnstt_udp_frame_decode_hdr(frame, dip, &dport, &dlen) == 0, "frame decode hdr len %zu", lens[k]);
        CHECK(memcmp(dip, ip, 4) == 0 && dport == 5353 && dlen == lens[k], "frame isi len %zu", lens[k]);
        CHECK(memcmp(frame + 8, pay, lens[k]) == 0, "frame payload len %zu", lens[k]);
    }
    /* frame kebesaran: encode tolak, decode hdr tolak */
    CHECK(dnstt_udp_frame_encode(ip, 53, pay, DNSTT_UDP_RELAY_MAX_PAYLOAD + 1, frame, sizeof frame) == -1,
          "frame encode > maks tidak ditolak");
    uint8_t bighdr[8] = { 1, 1, 1, 1, 0, 53, 0x40, 0x01 }; /* len 16385 */
    uint8_t dip[4]; uint16_t dport, dlen;
    CHECK(dnstt_udp_frame_decode_hdr(bighdr, dip, &dport, &dlen) == -1, "frame hdr len 16385 tidak ditolak");
    /* datagram aplikasi round-trip + terlalu pendek */
    static uint8_t dg[6 + DNSTT_UDP_RELAY_MAX_PAYLOAD];
    long n = dnstt_udp_app_build(ip, 53, pay, 100, dg, sizeof dg);
    CHECK(n == 106, "app build -> %ld", n);
    uint8_t aip[4]; uint16_t aport; const uint8_t *apl; size_t aplen;
    CHECK(dnstt_udp_app_parse(dg, (size_t)n, aip, &aport, &apl, &aplen) == 0, "app parse gagal");
    CHECK(memcmp(aip, ip, 4) == 0 && aport == 53 && aplen == 100 && memcmp(apl, pay, 100) == 0, "app isi");
    CHECK(dnstt_udp_app_parse(dg, 5, aip, &aport, &apl, &aplen) == -1, "app parse < 6 byte lolos");
    CHECK(dnstt_udp_app_parse(dg, 6, aip, &aport, &apl, &aplen) == 0 && aplen == 0, "app payload kosong");
    CHECK(dnstt_udp_app_build(ip, 53, pay, DNSTT_UDP_RELAY_MAX_PAYLOAD + 1, dg, sizeof dg) == -1,
          "app build > maks tidak ditolak");
    /* peta pengirim */
    dnstt_udp_peer_map m;
    dnstt_udp_peer_map_init(&m);
    struct sockaddr_in s1, s2, out;
    memset(&s1, 0, sizeof s1); s1.sin_family = AF_INET; s1.sin_port = htons(50001);
    inet_pton(AF_INET, "127.0.0.1", &s1.sin_addr);
    memset(&s2, 0, sizeof s2); s2.sin_family = AF_INET; s2.sin_port = htons(50002);
    inet_pton(AF_INET, "127.0.0.1", &s2.sin_addr);
    uint8_t ip2[4] = { 1, 1, 1, 1 };
    dnstt_udp_peer_map_put(&m, ip, 53, &s1);
    dnstt_udp_peer_map_put(&m, ip2, 5353, &s2);
    CHECK(dnstt_udp_peer_map_get(&m, ip, 53, &out) == 0 && out.sin_port == s1.sin_port, "peta get 8.8.4.4:53");
    CHECK(dnstt_udp_peer_map_get(&m, ip2, 5353, &out) == 0 && out.sin_port == s2.sin_port, "peta get 1.1.1.1:5353");
    CHECK(dnstt_udp_peer_map_get(&m, ip, 5353, &out) == -1, "peta get port lain lolos");
    /* update pengirim yang sama, lalu isi sampai penuh + timpa */
    dnstt_udp_peer_map_put(&m, ip, 53, &s2);
    CHECK(dnstt_udp_peer_map_get(&m, ip, 53, &out) == 0 && out.sin_port == s2.sin_port, "peta update pengirim");
    for (int i = 0; i < DNSTT_UDP_PEER_MAP_SIZE + 5; i++) {
        uint8_t tip[4] = { 10, 0, (uint8_t)(i >> 8), (uint8_t)i };
        dnstt_udp_peer_map_put(&m, tip, 1000 + (uint16_t)i, &s1);
    }
    int found = 0;
    for (int i = 0; i < DNSTT_UDP_PEER_MAP_SIZE + 5; i++) {
        uint8_t tip[4] = { 10, 0, (uint8_t)(i >> 8), (uint8_t)i };
        if (dnstt_udp_peer_map_get(&m, tip, 1000 + (uint16_t)i, &out) == 0) found++;
    }
    CHECK(found == DNSTT_UDP_PEER_MAP_SIZE, "peta penuh: %d entri (harap %d)", found, DNSTT_UDP_PEER_MAP_SIZE);
    /* predikat tujuan terblokir (tahap 2): private/loopback/
     * link-local/CGNAT/multicast/reserved/broadcast/port 0
     * diblokir; unicast publik port berapa pun lolos. */
    {
        static const uint8_t blocked[][4] = {
            {0,0,0,0},{0,1,2,3},{10,0,0,1},{100,64,0,1},{100,127,255,1},
            {127,0,0,1},{169,254,1,1},{172,16,0,1},{172,31,255,1},
            {192,0,0,1},{192,0,2,1},{192,88,99,1},{192,168,1,1},
            {198,18,0,1},{198,19,0,1},{198,51,100,1},{203,0,113,1},
            {224,0,0,251},{239,255,255,250},{240,0,0,1},{255,255,255,255}
        };
        for (size_t i = 0; i < sizeof blocked / sizeof blocked[0]; i++)
            CHECK(dnstt_udp_dst_blocked(blocked[i], 12345) == 1,
                  "tujuan %u.%u.%u.%u tidak diblokir",
                  blocked[i][0], blocked[i][1], blocked[i][2], blocked[i][3]);
        static const uint8_t allowed[][4] = {
            {1,1,1,1},{8,8,8,8},{9,9,9,9},{45,33,32,156},
            {100,63,0,1},{100,128,0,1},{172,15,0,1},{172,32,0,1},
            {192,0,1,1},{192,0,3,1},{192,31,196,1},{198,20,0,1},
            {203,0,114,1},{223,255,255,1}
        };
        for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; i++) {
            CHECK(dnstt_udp_dst_blocked(allowed[i], 53) == 0,
                  "tujuan publik %u.%u.%u.%u:53 diblokir",
                  allowed[i][0], allowed[i][1], allowed[i][2], allowed[i][3]);
            CHECK(dnstt_udp_dst_blocked(allowed[i], 51820) == 0,
                  "tujuan publik %u.%u.%u.%u:51820 diblokir",
                  allowed[i][0], allowed[i][1], allowed[i][2], allowed[i][3]);
        }
        uint8_t pub[4] = {8,8,8,8};
        CHECK(dnstt_udp_dst_blocked(pub, 0) == 1, "port 0 tidak diblokir");
    }
    /* token bucket: burst habis -> buang + terhitung; isi ulang
     * menurut waktu; byte bucket memotong datagram besar. */
    {
        dnstt_udp_rate r;
        dnstt_udp_rate_init(&r, 10, 3, 1000, 2500); /* 10 pkt/dtk burst 3, 1000 B/dtk burst 2500 */
        CHECK(dnstt_udp_rate_allow(&r, 100, 100000) == 1, "bucket paket 1 ditolak");
        CHECK(dnstt_udp_rate_allow(&r, 100, 100000) == 1, "bucket paket 2 ditolak");
        CHECK(dnstt_udp_rate_allow(&r, 100, 100000) == 1, "bucket paket 3 ditolak");
        CHECK(dnstt_udp_rate_allow(&r, 100, 100000) == 0, "bucket burst tidak memotong paket 4");
        uint64_t blk = 9, dr = 9;
        dnstt_udp_rate_blocked_inc(&r);
        dnstt_udp_rate_stats(&r, &blk, &dr);
        CHECK(blk == 1 && dr == 1, "counter bucket salah blokir %llu batas %llu",
              (unsigned long long)blk, (unsigned long long)dr);
        /* +200 ms = +2 token paket, +200 byte */
        CHECK(dnstt_udp_rate_allow(&r, 100, 100200) == 1, "bucket isi ulang paket 1 ditolak");
        CHECK(dnstt_udp_rate_allow(&r, 100, 100200) == 1, "bucket isi ulang paket 2 ditolak");
        CHECK(dnstt_udp_rate_allow(&r, 100, 100200) == 0, "bucket isi ulang kelebihan");
        dnstt_udp_rate_destroy(&r);
        dnstt_udp_rate_init(&r, 1000, 1000, 1000, 2500);
        CHECK(dnstt_udp_rate_allow(&r, 2000, 200000) == 1, "bucket byte 2000 ditolak");
        CHECK(dnstt_udp_rate_allow(&r, 1000, 200000) == 0, "bucket byte tidak memotong 3000>2500");
        CHECK(dnstt_udp_rate_allow(&r, 500, 200000) == 1, "bucket byte sisa 500 ditolak");
        CHECK(dnstt_udp_rate_allow(&r, 1, 201000) == 1, "bucket byte isi ulang 1 dtk ditolak");
        dnstt_udp_rate_destroy(&r);
        /* bucket fragmen (byte_rate=0): byte diabaikan */
        dnstt_udp_rate_init(&r, 2, 2, 0, 0);
        CHECK(dnstt_udp_rate_allow(&r, 16384, 300000) == 1, "bucket fragmen 1 ditolak");
        CHECK(dnstt_udp_rate_allow(&r, 16384, 300000) == 1, "bucket fragmen 2 ditolak");
        CHECK(dnstt_udp_rate_allow(&r, 16384, 300000) == 0, "bucket fragmen tidak memotong");
        dnstt_udp_rate_destroy(&r);
    }
    printf("unit: %s\n", fails ? "ADA YANG GAGAL" : "OK");
}

/* ================= antrean wire (pola test_server_e2e.c) ================= */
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
struct pipe_tp { struct wq *out, *in; };
static int tp_send(void *ctx, const uint8_t *w, size_t n) { struct pipe_tp *p = ctx; return wq_push(p->out, w, n); }
static int tp_recv(void *ctx, uint8_t *w, size_t cap, int tmo) { struct pipe_tp *p = ctx; return wq_pop(p->in, w, cap, tmo); }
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
/* ================= transport UDP palsu (echo dalam memori) ================= */
/* send() menyimpan datagram sebagai balasan tertunda (src = tujuan
 * yang dikirim); recv() mengembalikannya. Semantik echo: balasan
 * datang dari alamat yang dituju. */
struct fake_udp {
    pthread_mutex_t mu; pthread_cond_t cond;
    uint8_t ip[4]; uint16_t port;
    uint8_t payload[DNSTT_UDP_RELAY_MAX_PAYLOAD];
    size_t len; int has; int closed;
};
static int fake_send(void *ctx, const uint8_t ip[4], uint16_t port, const uint8_t *payload, size_t len) {
    struct fake_udp *f = ctx;
    pthread_mutex_lock(&f->mu);
    if (!f->closed && len <= DNSTT_UDP_RELAY_MAX_PAYLOAD) {
        memcpy(f->ip, ip, 4); f->port = port;
        memcpy(f->payload, payload, len); f->len = len; f->has = 1;
        pthread_cond_signal(&f->cond);
    }
    pthread_mutex_unlock(&f->mu);
    return 0;
}
static int fake_recv(void *ctx, uint8_t ip[4], uint16_t *port, uint8_t *payload, size_t cap, size_t *out_len, int timeout_ms) {
    struct fake_udp *f = ctx;
    struct timespec dl; clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += timeout_ms / 1000; dl.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }
    pthread_mutex_lock(&f->mu);
    while (!f->has && !f->closed) {
        if (pthread_cond_timedwait(&f->cond, &f->mu, &dl) != 0) break;
    }
    int rc = 0;
    if (f->closed) rc = -1;
    else if (f->has) {
        if (f->len > cap) { f->has = 0; rc = 0; }
        else { memcpy(ip, f->ip, 4); *port = f->port; memcpy(payload, f->payload, f->len); *out_len = f->len; rc = 1; f->has = 0; }
    }
    pthread_mutex_unlock(&f->mu);
    return rc;
}
static void fake_close(void *ctx) {
    struct fake_udp *f = ctx;
    pthread_mutex_lock(&f->mu); f->closed = 1; pthread_cond_broadcast(&f->cond); pthread_mutex_unlock(&f->mu);
}
static void fake_destroy(void *ctx) {
    struct fake_udp *f = ctx;
    pthread_mutex_destroy(&f->mu); pthread_cond_destroy(&f->cond); free(f);
}
static dnstt_udp_transport *fake_factory(void *ctx) {
    (void)ctx;
    struct fake_udp *f = calloc(1, sizeof *f);
    if (!f) return NULL;
    pthread_mutex_init(&f->mu, NULL); pthread_cond_init(&f->cond, NULL);
    dnstt_udp_transport *tp = calloc(1, sizeof *tp);
    if (!tp) { free(f); return NULL; }
    tp->ctx = f; tp->send = fake_send; tp->recv = fake_recv; tp->close = fake_close; tp->destroy = fake_destroy;
    return tp;
}
/* ================= echo TCP upstream + forwarder lokal ================= */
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
static void *accept_main(void *arg) {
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
/* ================= setup sesi pipa ================= */
/* ptp/stp HARUS hidup selama sesi/server (transport menyimpan
 * pointer ctx-nya) — karena itu anggota e2e_env, bukan lokal
 * e2e_setup (lokal mati saat setup kembali -> use-after-free). */
struct e2e_env { struct wq q_c2s, q_s2c; struct pipe_tp ptp; struct srv_tp stp; dnstt_server *sv; dnstt_session *sess; };
static int e2e_setup(struct e2e_env *e, const uint8_t priv[32], const uint8_t pub[32], int use_fake) {
    wq_init(&e->q_c2s); wq_init(&e->q_s2c);
    e->stp.out = &e->q_s2c;
    dnstt_server_transport transport = { &e->stp, srv_send };
    e->sv = dnstt_server_new(&transport, "t.example.com", priv, "127.0.0.1:19001", DNSTT_MODE_TXT, 1232);
    if (!e->sv) return -1;
    if (use_fake) dnstt_server_set_udp_factory(e->sv, fake_factory, NULL);
    struct pump_ctx *pc = malloc(sizeof *pc);
    if (!pc) return -1;
    pc->in = &e->q_c2s; pc->sv = e->sv;
    pthread_t pt;
    pthread_create(&pt, NULL, pump_main_fn, pc);
    e->ptp.out = &e->q_c2s; e->ptp.in = &e->q_s2c;
    dnstt_dns_transport tp = { &e->ptp, tp_send, tp_recv };
    e->sess = dnstt_session_new(&tp, "t.example.com", -1);
    if (!e->sess) return -1;
    g_smux = dnstt_session_connect(e->sess, pub);
    if (!g_smux) return -1;
    return 0;
}
/* ================= bantu frame relay ================= */
static int relay_write_frame(dnstt_smux_stream *st, const uint8_t ip[4], uint16_t port,
                             const uint8_t *payload, size_t len) {
    static __thread uint8_t frame[8 + DNSTT_UDP_RELAY_MAX_PAYLOAD];
    long n = dnstt_udp_frame_encode(ip, port, payload, len, frame, sizeof frame);
    if (n < 0) return -1;
    return dnstt_smux_write(st, frame, (size_t)n);
}
static int relay_read_frame(dnstt_smux_stream *st, uint8_t ip[4], uint16_t *port,
                            uint8_t *payload, size_t cap, size_t *out_len) {
    uint8_t hdr[8];
    long h = dnstt_smux_read(st, hdr, 8);
    if (h != 8) return -1;
    uint16_t plen;
    if (dnstt_udp_frame_decode_hdr(hdr, ip, port, &plen) != 0) return -1;
    if (plen > cap) return -1;
    long r = dnstt_smux_read(st, payload, plen);
    if (r != plen) return -1;
    *out_len = plen;
    return 0;
}
static int hexval(char c) { return c <= '9' ? c - '0' : c <= 'f' ? c - 'a' + 10 : c - 'A' + 10; }
static void unhex(const char *s, uint8_t *out, size_t n) { for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(hexval(s[2*i]) * 16 + hexval(s[2*i+1])); }

/* ================= anak A: relay e2e + TCP sesudah relay ================= */
static int run_relay_child(const uint8_t priv[32], const uint8_t pub[32]) {
    static struct e2e_env e;
    if (e2e_setup(&e, priv, pub, 1) != 0) { printf("[relay] GAGAL setup sesi\n"); return 1; }
    printf("[relay] handshake client <-> server: OK\n");
    dnstt_smux_stream *relay = dnstt_smux_open_stream(g_smux);
    if (!relay) { printf("[relay] GAGAL buka stream relay\n"); return 1; }
    if (dnstt_smux_write(relay, dnstt_udp_relay_magic, DNSTT_UDP_RELAY_MAGIC_LEN) != 0) {
        printf("[relay] GAGAL kirim magic\n"); return 1;
    }
    printf("[relay] stream relay dibuka + magic terkirim: OK\n");
    /* datagram 1: kecil ke 8.8.8.8:53 */
    uint8_t ip1[4] = { 8, 8, 8, 8 };
    const char *q1 = "dns-query-1";
    if (relay_write_frame(relay, ip1, 53, (const uint8_t *)q1, strlen(q1)) != 0) {
        printf("[relay] GAGAL tulis frame 1\n"); return 1;
    }
    uint8_t rip[4]; uint16_t rport; static uint8_t rpay[8192]; size_t rlen = 0;
    if (relay_read_frame(relay, rip, &rport, rpay, sizeof rpay, &rlen) != 0) {
        printf("[relay] GAGAL baca balasan 1\n"); return 1;
    }
    if (memcmp(rip, ip1, 4) != 0 || rport != 53 || rlen != strlen(q1) || memcmp(rpay, q1, rlen) != 0) {
        printf("[relay] GAGAL: balasan 1 salah (src/port/isi)\n"); return 1;
    }
    printf("[relay] datagram 8.8.8.8:53 bolak-balik: OK\n");
    /* datagram 2: 500 byte ke 1.1.1.1:5353 */
    uint8_t ip2[4] = { 1, 1, 1, 1 };
    static uint8_t big[500], back[500];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 11 + 1);
    if (relay_write_frame(relay, ip2, 5353, big, sizeof big) != 0) {
        printf("[relay] GAGAL tulis frame 2\n"); return 1;
    }
    if (relay_read_frame(relay, rip, &rport, back, sizeof back, &rlen) != 0) {
        printf("[relay] GAGAL baca balasan 2\n"); return 1;
    }
    if (memcmp(rip, ip2, 4) != 0 || rport != 5353 || rlen != sizeof big || memcmp(back, big, sizeof big) != 0) {
        printf("[relay] GAGAL: balasan 2 salah\n"); return 1;
    }
    printf("[relay] datagram 500 byte 1.1.1.1:5353 bolak-balik: OK\n");
    /* datagram 3: payload kosong ke 9.9.9.9:53 */
    uint8_t ip3[4] = { 9, 9, 9, 9 };
    if (relay_write_frame(relay, ip3, 53, NULL, 0) != 0) {
        printf("[relay] GAGAL tulis frame 3\n"); return 1;
    }
    if (relay_read_frame(relay, rip, &rport, rpay, sizeof rpay, &rlen) != 0) {
        printf("[relay] GAGAL baca balasan 3\n"); return 1;
    }
    if (memcmp(rip, ip3, 4) != 0 || rport != 53 || rlen != 0) {
        printf("[relay] GAGAL: balasan 3 salah\n"); return 1;
    }
    printf("[relay] datagram payload kosong: OK\n");
    /* datagram 4: tujuan private lewat relay HARUS diblokir server
     * (fallback tidak mengalahkan blokir); balasan pertama yang
     * tiba harus milik datagram publik berikutnya. */
    uint8_t ip_priv[4] = { 192, 168, 1, 1 };
    const char *qpriv = "ke-privat";
    if (relay_write_frame(relay, ip_priv, 53, (const uint8_t *)qpriv, strlen(qpriv)) != 0) {
        printf("[relay] GAGAL tulis frame privat\n"); return 1;
    }
    const char *q4 = "sesudah-privat";
    if (relay_write_frame(relay, ip1, 12345, (const uint8_t *)q4, strlen(q4)) != 0) {
        printf("[relay] GAGAL tulis frame publik sesudah privat\n"); return 1;
    }
    if (relay_read_frame(relay, rip, &rport, rpay, sizeof rpay, &rlen) != 0) {
        printf("[relay] GAGAL baca balasan sesudah privat\n"); return 1;
    }
    if (memcmp(rip, ip1, 4) != 0 || rport != 12345 || rlen != strlen(q4) || memcmp(rpay, q4, rlen) != 0) {
        printf("[relay] GAGAL: tujuan private lewat relay tidak diblokir\n"); return 1;
    }
    printf("[relay] tujuan private lewat relay diblokir server: OK\n");
    /* frame rusak: panjang 16385 -> server harus menutup stream */
    uint8_t badhdr[8] = { 1, 2, 3, 4, 0, 53, 0x40, 0x01 };
    if (dnstt_smux_write(relay, badhdr, 8) != 0) {
        printf("[relay] GAGAL tulis header rusak\n"); return 1;
    }
    uint8_t one;
    long rr = dnstt_smux_read(relay, &one, 1);
    if (rr > 0) { printf("[relay] GAGAL: stream tidak ditutup setelah frame rusak\n"); return 1; }
    printf("[relay] frame rusak (len 16385) -> stream ditutup: OK\n");
    /* TCP sesudah relay: stream baru harus tetap jalan */
    int lfd = tcp_listen(18082);
    if (lfd < 0) { printf("[relay] GAGAL listen lokal\n"); return 1; }
    pthread_t at;
    pthread_create(&at, NULL, accept_main, (void *)(long)lfd);
    int c1 = tcp_connect_local(18082);
    if (c1 < 0) { printf("[relay] GAGAL connect lokal\n"); return 1; }
    const char *m = "halo tcp sesudah relay";
    if (write_all_fd(c1, (const uint8_t *)m, strlen(m)) != 0) { printf("[relay] GAGAL tulis tcp\n"); return 1; }
    uint8_t buf[8192];
    if (read_exact_fd(c1, buf, strlen(m)) != 0 || memcmp(buf, m, strlen(m)) != 0) {
        printf("[relay] GAGAL echo tcp sesudah relay\n"); return 1;
    }
    printf("[relay] TCP sesudah relay tetap jalan: OK\n");
    close(c1);
    close(lfd);
    return 0;
}

/* ================= anak B: kompatibilitas v1 (tanpa relay) ================= */
static int run_v1_child(const uint8_t priv[32], const uint8_t pub[32]) {
    static struct e2e_env e;
    if (e2e_setup(&e, priv, pub, 0) != 0) { printf("[v1] GAGAL setup sesi\n"); return 1; }
    printf("[v1] handshake client <-> server: OK\n");
    int lfd = tcp_listen(18082);
    if (lfd < 0) { printf("[v1] GAGAL listen lokal\n"); return 1; }
    pthread_t at;
    pthread_create(&at, NULL, accept_main, (void *)(long)lfd);
    int c1 = tcp_connect_local(18082);
    if (c1 < 0) { printf("[v1] GAGAL connect lokal\n"); return 1; }
    const char *m = "halo v1 tanpa relay";
    if (write_all_fd(c1, (const uint8_t *)m, strlen(m)) != 0) { printf("[v1] GAGAL tulis\n"); return 1; }
    uint8_t buf[8192];
    if (read_exact_fd(c1, buf, strlen(m)) != 0 || memcmp(buf, m, strlen(m)) != 0) {
        printf("[v1] GAGAL echo (fallback intip magic rusak?)\n"); return 1;
    }
    printf("[v1] stream TCP pertama tanpa magic tetap jalan (fallback): OK\n");
    close(c1);
    close(lfd);
    return 0;
}

/* ================= anak C: timeout intip (server-bicara-dulu) ================= */
static int run_timeout_child(const uint8_t priv[32], const uint8_t pub[32]) {
    static struct e2e_env e;
    if (e2e_setup(&e, priv, pub, 0) != 0) { printf("[timeout] GAGAL setup sesi\n"); return 1; }
    printf("[timeout] handshake client <-> server: OK\n");
    int lfd = tcp_listen(18082);
    if (lfd < 0) { printf("[timeout] GAGAL listen lokal\n"); return 1; }
    pthread_t at;
    pthread_create(&at, NULL, accept_main, (void *)(long)lfd);
    int c1 = tcp_connect_local(18082);
    if (c1 < 0) { printf("[timeout] GAGAL connect lokal\n"); return 1; }
    /* Diam 2 detik: intip server (1 detik) harus timeout lalu dial
     * upstream; baru sesudah itu client mengirim. */
    sleep(2);
    const char *m = "halo sesudah intip timeout";
    if (write_all_fd(c1, (const uint8_t *)m, strlen(m)) != 0) { printf("[timeout] GAGAL tulis\n"); return 1; }
    uint8_t buf[8192];
    if (read_exact_fd(c1, buf, strlen(m)) != 0 || memcmp(buf, m, strlen(m)) != 0) {
        printf("[timeout] GAGAL echo sesudah intip timeout\n"); return 1;
    }
    printf("[timeout] stream diam 2 detik tetap didial + echo: OK\n");
    close(c1);
    close(lfd);
    return 0;
}

/* ================= main ================= */
/* Anak yang sedang jalan (bila ada) — watchdog membunuhnya juga
 * supaya tidak tertinggal menggantung sesudah parent _exit. */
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
    alarm(120);   /* jangan gantung CI selamanya bila ada deadlock */
    test_unit();
    if (fails) { printf("UNIT: %d GAGAL\n", fails); return 1; }
    uint8_t priv[32], pub[32];
    unhex("9ef2d8d8a76a79f4c13cd8600ebfe91f9c351daa79363743d3407c2237011262", priv, 32);
    if (dnstt_noise_pubkey_from_privkey(priv, pub) != 0) { printf("GAGAL derive pubkey\n"); return 1; }
    int efd = tcp_listen(19001);
    if (efd < 0) { printf("GAGAL listen echo\n"); return 1; }
    pthread_t et;
    pthread_create(&et, NULL, echo_main, (void *)(long)efd);
    /* Tiap putaran e2e jalan di proses anak sendiri (pola
     * test_server_e2e.c): thread latar sesi tidak berhenti bersih. */
    int (*runs[3])(const uint8_t *, const uint8_t *) = { run_relay_child, run_v1_child, run_timeout_child };
    const char *names[3] = { "relay-e2e", "v1-kompat", "timeout-intip" };
    for (int i = 0; i < 3; i++) {
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            int rc = runs[i](priv, pub);
            fflush(stdout);
            _exit(rc);
        }
        g_child_pid = pid;
        int status = 0;
        waitpid(pid, &status, 0);
        g_child_pid = 0;
        if (WIFSIGNALED(status)) {
            printf("E2E UDP RELAY: putaran %s MATI sinyal %d\n", names[i], WTERMSIG(status));
            fails++;
        } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            printf("E2E UDP RELAY: putaran %s GAGAL (exit %d)\n", names[i],
                   WIFEXITED(status) ? WEXITSTATUS(status) : -1);
            fails++;
        }
    }
    if (fails) { printf("TES UDP RELAY: %d GAGAL\n", fails); return 1; }
    printf("SEMUA TES UDP RELAY LULUS\n");
    return 0;
}
