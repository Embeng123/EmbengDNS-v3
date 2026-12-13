#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
/* Tes konkurensi smux + relay (perbaikan head-of-line blocking):
 * 1. Penulis yang macet di transport (simulasi backpressure KCP)
 *    TIDAK boleh menahan penulis stream lain atau pompa masuk:
 *    - tulis stream lain tetap kembali cepat (hanya mengantre),
 *    - data masuk dari peer tetap sampai ke pembaca selama penulis
 *      macet (pompa tidak tertahan mutex sesi),
 *    - sesudah transport dibuka lagi, semua data sampai utuh +
 *      berurutan per stream, FIN datang sesudah data.
 * 2. Frame relay besar (8192 byte) ditulis bertahap: tidak ada frame
 *    smux (PSH) yang lebih besar dari DNSTT_UDP_RELAY_WRITE_CHUNK,
 *    datagram kecil tetap satu frame, dan isi frame utuh.
 *
 * Transport DIPALSUKAN (antrean byte dalam memori + gerbang yang bisa
 * ditutup/dibuka tes) — tanpa UDP beneran (sandbox memblokir UDP)
 * dan tanpa KCP (backpressure disimulasikan gerbang). Yang diuji:
 * perilaku mutex/antrean smux + pemotongan tulis relay.
 * TIDAK diuji di sini: backpressure KCP beneran di bawah loss +
 * interleaving di kabel DNS (butuh VPS/HP — lihat laporan). */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <time.h>
#include "../src/dnstt_smux.h"
#include "../src/dnstt_udp_relay.h"

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("GAGAL: " __VA_ARGS__); printf("\n"); fails++; } \
} while (0)

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ================= antrean byte dalam memori ================= */
struct bq {
    pthread_mutex_t mu; pthread_cond_t cond;
    uint8_t *buf; size_t len, cap, off;
};
static void bq_init(struct bq *q) {
    memset(q, 0, sizeof *q);
    pthread_mutex_init(&q->mu, NULL);
    pthread_cond_init(&q->cond, NULL);
}
static void bq_push(struct bq *q, const uint8_t *d, size_t n) {
    pthread_mutex_lock(&q->mu);
    if (q->off > 0 && q->off == q->len) q->off = q->len = 0;
    if (q->len + n > q->cap) {
        if (q->off > 0) { memmove(q->buf, q->buf + q->off, q->len - q->off); q->len -= q->off; q->off = 0; }
        size_t nc = q->cap ? q->cap : 65536;
        while (nc < q->len + n) nc *= 2;
        q->buf = realloc(q->buf, nc);
        q->cap = nc;
    }
    memcpy(q->buf + q->len, d, n);
    q->len += n;
    pthread_cond_broadcast(&q->cond);
    pthread_mutex_unlock(&q->mu);
}
static void bq_pop_exact(struct bq *q, uint8_t *out, size_t n) {
    pthread_mutex_lock(&q->mu);
    while (q->len - q->off < n)
        pthread_cond_wait(&q->cond, &q->mu);
    memcpy(out, q->buf + q->off, n);
    q->off += n;
    if (q->off == q->len) q->off = q->len = 0;
    pthread_mutex_unlock(&q->mu);
}

/* ================= gerbang transport (simulasi macet) ================= */
static pthread_mutex_t gate_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cond = PTHREAD_COND_INITIALIZER;
static int gate_open = 1;
static void gate_set(int open) {
    pthread_mutex_lock(&gate_mu);
    gate_open = open;
    pthread_cond_broadcast(&gate_cond);
    pthread_mutex_unlock(&gate_mu);
}
struct pipe_io { struct bq *out, *in; };
static int io_write(void *ctx, const uint8_t *b, size_t n) {
    struct pipe_io *p = ctx;
    pthread_mutex_lock(&gate_mu);
    while (!gate_open) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 30; /* pengaman: jangan gantung tes selamanya */
        if (pthread_cond_timedwait(&gate_cond, &gate_mu, &ts) != 0) {
            pthread_mutex_unlock(&gate_mu);
            return -1;
        }
    }
    pthread_mutex_unlock(&gate_mu);
    bq_push(p->out, b, n);
    return 0;
}
static int io_read(void *ctx, uint8_t *b, size_t n) {
    struct pipe_io *p = ctx;
    bq_pop_exact(p->in, b, n);
    return 0;
}

/* ================= pencatat frame mentah (sisi "peer") ================= */
#define CMD_SYN 0
#define CMD_FIN 1
#define CMD_PSH 2
struct rec {
    uint32_t sid;
    uint8_t *data; size_t len, cap;
    size_t max_psh; int syn, fin, psh_frames, psh_after_fin;
};
static struct rec recs[32];
static int nrecs = 0;
static pthread_mutex_t rec_mu = PTHREAD_MUTEX_INITIALIZER;
static struct bq q_c2s;
static void *reader_main(void *arg) {
    (void)arg;
    for (;;) {
        uint8_t hdr[8];
        bq_pop_exact(&q_c2s, hdr, 8);
        uint8_t cmd = hdr[1];
        uint16_t len = (uint16_t)(hdr[2] | (hdr[3] << 8));
        uint32_t sid = (uint32_t)hdr[4] | ((uint32_t)hdr[5] << 8)
                     | ((uint32_t)hdr[6] << 16) | ((uint32_t)hdr[7] << 24);
        static __thread uint8_t pay[65536];
        if (len) bq_pop_exact(&q_c2s, pay, len);
        pthread_mutex_lock(&rec_mu);
        struct rec *r = NULL;
        for (int i = 0; i < nrecs; i++)
            if (recs[i].sid == sid) r = &recs[i];
        if (!r && nrecs < 32) { r = &recs[nrecs++]; memset(r, 0, sizeof *r); r->sid = sid; }
        if (r) {
            if (cmd == CMD_SYN) r->syn++;
            else if (cmd == CMD_FIN) r->fin++;
            else if (cmd == CMD_PSH) {
                r->psh_frames++;
                if (len > r->max_psh) r->max_psh = len;
                if (r->fin) r->psh_after_fin++;
                if (r->len + len > r->cap) {
                    size_t nc = r->cap ? r->cap : 65536;
                    while (nc < r->len + len) nc *= 2;
                    r->data = realloc(r->data, nc);
                    r->cap = nc;
                }
                memcpy(r->data + r->len, pay, len);
                r->len += len;
            }
        }
        pthread_mutex_unlock(&rec_mu);
    }
    return NULL;
}
static struct rec *rec_find(uint32_t sid) {
    pthread_mutex_lock(&rec_mu);
    struct rec *r = NULL;
    for (int i = 0; i < nrecs; i++)
        if (recs[i].sid == sid) r = &recs[i];
    pthread_mutex_unlock(&rec_mu);
    return r;
}
/* Tunggu sampai kondisi terpenuhi (dicek tiap 10 ms) atau timeout. */
static int wait_until(int (*pred)(void *), void *arg, long timeout_ms) {
    long dl = now_ms() + timeout_ms;
    while (now_ms() < dl) {
        if (pred(arg)) return 1;
        struct timespec ts = { 0, 10 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    return pred(arg);
}
static int pred_syn2(void *arg) {
    (void)arg;
    pthread_mutex_lock(&rec_mu);
    int n = 0;
    for (int i = 0; i < nrecs; i++) n += recs[i].syn;
    pthread_mutex_unlock(&rec_mu);
    return n >= 2;
}
struct wait_len { uint32_t sid; size_t len; };
static int pred_len(void *arg) {
    struct wait_len *w = arg;
    struct rec *r = rec_find(w->sid);
    return r && r->len >= w->len;
}
static int pred_fin(void *arg) {
    uint32_t sid = (uint32_t)(long)arg;
    struct rec *r = rec_find(sid);
    return r && r->fin >= 1;
}

/* ================= transport UDP palsu untuk serve relay ================= */
struct fake_udp2 {
    pthread_mutex_t mu;
    const uint8_t *dg[4]; size_t dg_len[4];
    uint8_t dg_ip[4][4]; uint16_t dg_port[4];
    int count, idx, closed;
};
static int fake2_send(void *ctx, const uint8_t ip[4], uint16_t port,
                      const uint8_t *payload, size_t len) {
    (void)ctx; (void)ip; (void)port; (void)payload; (void)len;
    return 0; /* arah stream->UDP tak dipakai tes ini */
}
static int fake2_recv(void *ctx, uint8_t ip[4], uint16_t *port,
                      uint8_t *payload, size_t cap, size_t *out_len,
                      int timeout_ms) {
    struct fake_udp2 *f = ctx;
    (void)timeout_ms;
    pthread_mutex_lock(&f->mu);
    if (f->closed) { pthread_mutex_unlock(&f->mu); return -1; }
    if (f->idx >= f->count) { pthread_mutex_unlock(&f->mu); return 0; }
    int i = f->idx++;
    if (f->dg_len[i] > cap) { pthread_mutex_unlock(&f->mu); return 0; }
    memcpy(ip, f->dg_ip[i], 4);
    *port = f->dg_port[i];
    memcpy(payload, f->dg[i], f->dg_len[i]);
    *out_len = f->dg_len[i];
    pthread_mutex_unlock(&f->mu);
    return 1;
}
static void fake2_close(void *ctx) {
    struct fake_udp2 *f = ctx;
    pthread_mutex_lock(&f->mu);
    f->closed = 1;
    pthread_mutex_unlock(&f->mu);
}
static void fake2_destroy(void *ctx) { (void)ctx; }

/* ================= penulis besar (thread A) ================= */
static dnstt_smux_stream *g_s1;
static uint8_t big1[65536];
static int big_rc = -99;
static long big_ms = -1;
static void *writer_big(void *arg) {
    (void)arg;
    long t0 = now_ms();
    big_rc = dnstt_smux_write(g_s1, big1, sizeof big1);
    big_ms = now_ms() - t0;
    return NULL;
}

struct serve_arg { dnstt_smux_stream *st; const dnstt_udp_transport *tp; };
static void *serve_fn(void *a) {
    struct serve_arg *x = a;
    dnstt_udp_relay_serve(x->st, x->tp, NULL, NULL);
    return NULL;
}

static void watchdog_handler(int sig) {
    (void)sig;
    printf("WATCHDOG: tes menggantung, dibunuh\n");
    fflush(stdout);
    _exit(1);
}

int main(void) {
    signal(SIGALRM, watchdog_handler);
    alarm(60);
    for (size_t i = 0; i < sizeof big1; i++) big1[i] = (uint8_t)(i * 13 + 5);
    bq_init(&q_c2s);
    static struct bq q_s2c;
    bq_init(&q_s2c);
    pthread_t rt;
    pthread_create(&rt, NULL, reader_main, NULL);

    struct pipe_io pio = { &q_c2s, &q_s2c };
    dnstt_io io = { &pio, io_write, io_read };
    dnstt_smux_session *sess = dnstt_smux_client_new(&io);
    if (!sess) { printf("GAGAL buat sesi smux\n"); return 1; }

    /* ---------- bagian 1: penulis macet vs stream lain + pompa ---------- */
    printf("== bagian 1: penulis macet tidak menahan stream lain/pompa ==\n");
    g_s1 = dnstt_smux_open_stream(sess);
    dnstt_smux_stream *s2 = dnstt_smux_open_stream(sess);
    CHECK(g_s1 && s2, "buka 2 stream");
    CHECK(wait_until(pred_syn2, NULL, 5000), "SYN kedua stream tak sampai (gerbang terbuka)");
    uint32_t sid1 = dnstt_smux_stream_id(g_s1);
    uint32_t sid2 = dnstt_smux_stream_id(s2);
    printf("stream dibuka: sid %u & %u\n", sid1, sid2);

    gate_set(0); /* transport macet mulai sekarang */
    pthread_t ta;
    pthread_create(&ta, NULL, writer_big, NULL);
    /* Beri waktu thread penulis mulai + antre, lalu thread penulis
     * sesi pasti macet di gerbang pada potongan pertama. */
    struct timespec ts = { 0, 300 * 1000 * 1000 };
    nanosleep(&ts, NULL);
    /* Tulis kecil di stream lain: harus kembali CEPAT walau penulis
     * pertama macet (dulu: menahan mu -> macet juga). */
    const char *kecil = "kecil-tapi-penting";
    long t0 = now_ms();
    int rc2 = dnstt_smux_write(s2, (const uint8_t *)kecil, strlen(kecil));
    long small_ms = now_ms() - t0;
    CHECK(rc2 == 0, "tulis kecil gagal rc=%d", rc2);
    CHECK(small_ms < 2000, "tulis kecil ikut macet: %ld ms (harap <2000)", small_ms);
    printf("tulis kecil saat penulis lain macet: %ld ms\n", small_ms);
    /* Data masuk dari peer: pompa harus tetap mengantar walau thread
     * penulis macet (dulu: pompa tertahan mu -> data masuk macet). */
    const char *balasan = "balasan-dari-peer";
    uint8_t inhdr[8] = { 2, CMD_PSH, (uint8_t)strlen(balasan), 0,
                         (uint8_t)sid2, (uint8_t)(sid2 >> 8),
                         (uint8_t)(sid2 >> 16), (uint8_t)(sid2 >> 24) };
    bq_push(&q_s2c, inhdr, 8);
    bq_push(&q_s2c, (const uint8_t *)balasan, strlen(balasan));
    uint8_t rbuf[256];
    t0 = now_ms();
    long nr = dnstt_smux_read_some(s2, rbuf, sizeof rbuf);
    long read_ms = now_ms() - t0;
    CHECK(nr == (long)strlen(balasan) && memcmp(rbuf, balasan, (size_t)nr) == 0,
          "baca balasan saat penulis macet gagal nr=%ld", nr);
    CHECK(read_ms < 5000, "baca balasan ikut macet: %ld ms (harap <5000)", read_ms);
    printf("baca data masuk saat penulis macet: %ld ms\n", read_ms);
    /* Buka gerbang: semua harus sampai utuh + berurutan. */
    gate_set(1);
    pthread_join(ta, NULL);
    CHECK(big_rc == 0, "tulis besar gagal rc=%d", big_rc);
    printf("tulis besar 64KB kembali dalam %ld ms (termasuk antre saat macet)\n", big_ms);
    struct wait_len w1 = { sid1, sizeof big1 };
    CHECK(wait_until(pred_len, &w1, 10000), "data besar tak sampai utuh");
    struct wait_len w2 = { sid2, strlen(kecil) };
    CHECK(wait_until(pred_len, &w2, 10000), "data kecil tak sampai utuh");
    struct rec *r1 = rec_find(sid1);
    struct rec *r2 = rec_find(sid2);
    CHECK(r1 && r1->len == sizeof big1 && memcmp(r1->data, big1, sizeof big1) == 0,
          "data besar rusak/tertukar (len=%zu)", r1 ? r1->len : 0);
    CHECK(r2 && r2->len == strlen(kecil) && memcmp(r2->data, kecil, strlen(kecil)) == 0,
          "data kecil rusak/tertukar (len=%zu)", r2 ? r2->len : 0);
    CHECK(r1 && r1->max_psh <= 32768, "frame PSH besar melebihi 32KB: %zu", r1 ? r1->max_psh : 0);
    printf("data besar + kecil sampai utuh sesudah gerbang dibuka: OK\n");
    /* FIN sesudah data, tanpa PSH sesudah FIN. */
    dnstt_smux_close_stream(g_s1);
    dnstt_smux_close_stream(s2);
    CHECK(wait_until(pred_fin, (void *)(long)sid1, 5000), "FIN s1 tak sampai");
    CHECK(wait_until(pred_fin, (void *)(long)sid2, 5000), "FIN s2 tak sampai");
    CHECK(r1 && r1->psh_after_fin == 0, "ada PSH sesudah FIN s1");
    CHECK(r2 && r2->psh_after_fin == 0, "ada PSH sesudah FIN s2");
    printf("FIN sesudah data, tanpa PSH sesudah FIN: OK\n");

    /* ---------- bagian 2: frame relay besar ditulis bertahap ---------- */
    printf("== bagian 2: frame relay besar ditulis bertahap (<=4096) ==\n");
    dnstt_smux_stream *s3 = dnstt_smux_open_stream(sess);
    CHECK(s3, "buka stream relay");
    uint32_t sid3 = dnstt_smux_stream_id(s3);
    if (dnstt_smux_write(s3, dnstt_udp_relay_magic, DNSTT_UDP_RELAY_MAGIC_LEN) != 0) {
        printf("GAGAL kirim magic relay\n");
        return 1;
    }
    static uint8_t dg_small[100], dg_big[8192];
    for (size_t i = 0; i < sizeof dg_small; i++) dg_small[i] = (uint8_t)(i * 3 + 1);
    for (size_t i = 0; i < sizeof dg_big; i++) dg_big[i] = (uint8_t)(i * 7 + 2);
    struct fake_udp2 fu;
    memset(&fu, 0, sizeof fu);
    pthread_mutex_init(&fu.mu, NULL);
    fu.dg[0] = dg_small; fu.dg_len[0] = sizeof dg_small;
    fu.dg_ip[0][0] = 8; fu.dg_ip[0][1] = 8; fu.dg_ip[0][2] = 8; fu.dg_ip[0][3] = 8;
    fu.dg_port[0] = 53;
    fu.dg[1] = dg_big; fu.dg_len[1] = sizeof dg_big;
    fu.dg_ip[1][0] = 1; fu.dg_ip[1][1] = 1; fu.dg_ip[1][2] = 1; fu.dg_ip[1][3] = 1;
    fu.dg_port[1] = 5353;
    fu.count = 2;
    static dnstt_udp_transport tp;
    tp.ctx = &fu; tp.send = fake2_send; tp.recv = fake2_recv;
    tp.close = fake2_close; tp.destroy = fake2_destroy;
    /* Gerbang ditutup dulu: serve mengantre frame relay, lalu tulis
     * kecil stream lain harus tetap kembali cepat. */
    struct wait_len wmagic = { sid3, DNSTT_UDP_RELAY_MAGIC_LEN };
    CHECK(wait_until(pred_len, &wmagic, 5000), "magic relay tak sampai");
    gate_set(0);
    /* serve jalan di thread sendiri (memblokir di read stream). */
    static struct serve_arg sa;
    sa.st = s3; sa.tp = &tp;
    pthread_t sth;
    pthread_create(&sth, NULL, serve_fn, &sa);
    ts.tv_nsec = 500 * 1000 * 1000;
    nanosleep(&ts, NULL);
    dnstt_smux_stream *s4 = dnstt_smux_open_stream(sess);
    CHECK(s4, "buka stream tcp keempat");
    uint32_t sid4 = dnstt_smux_stream_id(s4);
    const char *m4 = "tcp-kecil";
    t0 = now_ms();
    int rc4 = dnstt_smux_write(s4, (const uint8_t *)m4, strlen(m4));
    long small4_ms = now_ms() - t0;
    CHECK(rc4 == 0, "tulis tcp kecil gagal rc=%d", rc4);
    CHECK(small4_ms < 2000, "tulis tcp kecil ikut macet relay: %ld ms", small4_ms);
    gate_set(1);
    /* Isi stream relay yang diharapkan: magic + frame kecil + frame besar. */
    static uint8_t expect[5 + (8 + 100) + (8 + 8192)];
    size_t elen = 0;
    memcpy(expect + elen, dnstt_udp_relay_magic, 5); elen += 5;
    uint8_t ip1[4] = { 8, 8, 8, 8 };
    long f1 = dnstt_udp_frame_encode(ip1, 53, dg_small, sizeof dg_small,
                                     expect + elen, sizeof expect - elen);
    CHECK(f1 == (long)(8 + sizeof dg_small), "frame kecil harap 108 byte, jadi %ld", f1);
    elen += (size_t)f1;
    uint8_t ip2[4] = { 1, 1, 1, 1 };
    long f2 = dnstt_udp_frame_encode(ip2, 5353, dg_big, sizeof dg_big,
                                     expect + elen, sizeof expect - elen);
    CHECK(f2 == (long)(8 + sizeof dg_big), "frame besar harap 8200 byte, jadi %ld", f2);
    elen += (size_t)f2;
    struct wait_len w3 = { sid3, elen };
    CHECK(wait_until(pred_len, &w3, 10000), "frame relay tak sampai utuh (len harap %zu)", elen);
    struct wait_len w4 = { sid4, strlen(m4) };
    CHECK(wait_until(pred_len, &w4, 10000), "data tcp kecil tak sampai");
    struct rec *r3 = rec_find(sid3);
    struct rec *r4 = rec_find(sid4);
    CHECK(r3 && r3->len == elen && memcmp(r3->data, expect, elen) == 0,
          "isi frame relay rusak (len=%zu harap %zu)", r3 ? r3->len : 0, elen);
    CHECK(r3 && r3->max_psh <= DNSTT_UDP_RELAY_WRITE_CHUNK,
          "ada frame PSH relay %zu byte (batas %d)", r3 ? r3->max_psh : 0,
          DNSTT_UDP_RELAY_WRITE_CHUNK);
    CHECK(r3 && r3->psh_frames == 5,
          "frame relay besar harus jadi 5 PSH (5+108+4096+4096+8), jadi %d",
          r3 ? r3->psh_frames : 0);
    CHECK(r4 && r4->len == strlen(m4) && memcmp(r4->data, m4, strlen(m4)) == 0,
          "data tcp kecil rusak/tertukar");
    printf("frame relay 8192 byte jadi PSH <=4096 (maks %zu), datagram kecil 1 frame, isi utuh: OK\n",
           r3 ? r3->max_psh : 0);

    /* ---------- bagian 3: tulis coba (try) tidak pernah menunggu ----------
     * dnstt_smux_write_try_all dipakai jalur relay UDP dari thread pompa
     * datagram: relay yang macet (window peer habis) tidak boleh menahan
     * pompa. Pembaca mentah di sini TIDAK pernah mengirim UPD, jadi
     * window peer stream baru mentok di INITIAL_PEER_WINDOW (256KB)
     * dan tidak pernah terbuka lagi — tulis coba harus gagal CEPAT
     * (tanpa menunggu) begitu window habis, bukan menggantung. */
    printf("== bagian 3: tulis coba tidak menunggu saat window habis ==\n");
    dnstt_smux_stream *s5 = dnstt_smux_open_stream(sess);
    CHECK(s5, "buka stream kelima");
    uint32_t sid5 = dnstt_smux_stream_id(s5);
    const char *coba = "coba-try-kecil";
    t0 = now_ms();
    int rc_try = dnstt_smux_write_try_all(s5, (const uint8_t *)coba, strlen(coba));
    long try_ms = now_ms() - t0;
    CHECK(rc_try == 0, "tulis coba kecil gagal rc=%d", rc_try);
    CHECK(try_ms < 1000, "tulis coba kecil lambat: %ld ms", try_ms);
    struct wait_len w5 = { sid5, strlen(coba) };
    CHECK(wait_until(pred_len, &w5, 5000), "data tulis coba kecil tak sampai");
    struct rec *r5 = rec_find(sid5);
    CHECK(r5 && r5->len == strlen(coba) && memcmp(r5->data, coba, strlen(coba)) == 0,
          "isi tulis coba kecil rusak (len=%zu)", r5 ? r5->len : 0);
    /* Isi window sampai habis dengan potongan 64KB: tiap panggilan
     * harus kembali cepat; yang gagal (window habis) harus kembali
     * CEPAT juga (<1 detik) — bukan menggantung seperti tulis biasa. */
    static uint8_t isi[65536];
    for (size_t i = 0; i < sizeof isi; i++) isi[i] = (uint8_t)(i * 11 + 3);
    size_t diterima = 0;
    int gagal = 0;
    long gagal_ms = -1;
    for (int i = 0; i < 16; i++) {
        t0 = now_ms();
        int rc = dnstt_smux_write_try_all(s5, isi, sizeof isi);
        long ms = now_ms() - t0;
        CHECK(ms < 1000, "tulis coba ke-%d lambat: %ld ms (harap <1000)", i, ms);
        if (rc != 0) { gagal = 1; gagal_ms = ms; break; }
        diterima += sizeof isi;
    }
    CHECK(gagal, "tulis coba tidak pernah gagal walau window 256KB sudah diisi %zu byte", diterima);
    CHECK(diterima >= 192 * 1024 && diterima <= 256 * 1024,
          "byte diterima sebelum gagal aneh: %zu (harap 192KB..256KB)", diterima);
    printf("tulis coba: %zu byte diterima lalu gagal cepat (%ld ms) saat window habis: OK\n",
           diterima, gagal_ms);
    /* Sesudah gagal, tulis coba 64KB memang tidak muat — tapi tulis
     * coba yang LEBIH KECIL masih bisa masuk ke sisa window (tulis
     * coba itu atomik per panggilan: seluruh buffer atau tidak sama
     * sekali; sisa window di sini <64KB tapi >0). Isi sisanya dengan
     * tulis 1 byte sampai benar-benar habis, lalu pastikan 1 byte
     * pun gagal CEPAT. */
    uint8_t satu = 0xAA;
    size_t sisa = 0;
    int habis = 0;
    /* Sisa window di titik ini: 256KB − 14 byte (tulis kecil) −
     * 3×64KB = 65.522 byte, jadi loop butuh cap >65.522. */
    for (int i = 0; i < 70000; i++) {
        t0 = now_ms();
        int rc = dnstt_smux_write_try_all(s5, &satu, 1);
        CHECK(now_ms() - t0 < 1000, "tulis coba 1 byte lambat: %ld ms", now_ms() - t0);
        if (rc != 0) { habis = 1; break; }
        sisa++;
    }
    CHECK(habis, "tulis coba 1 byte tidak pernah gagal (sisa window tak habis-habis)");
    CHECK(sisa >= 60000 && sisa < 70000, "sisa window aneh: %zu byte 1-byte-an (harap ~65522)", sisa);
    t0 = now_ms();
    CHECK(dnstt_smux_write_try_all(s5, &satu, 1) != 0, "tulis coba 1 byte lolos padahal window habis");
    CHECK(now_ms() - t0 < 1000, "tulis coba 1 byte (window habis) lambat");
    printf("tulis coba atomik: 64KB gagal tapi %zu byte 1-byte-an masih masuk, lalu gagal cepat: OK\n", sisa);

    if (fails) { printf("TES SMUX CONCURRENT: %d GAGAL\n", fails); fflush(stdout); _exit(1); }
    printf("SEMUA TES SMUX CONCURRENT LULUS\n");
    /* _exit (bukan return): thread latar (pompa smux, pembaca frame,
     * serve relay) sengaja tidak diberhentikan bersih — pola yang
     * sama dipakai test_udp_relay.c (anak _exit). */
    fflush(stdout);
    _exit(0);
}
