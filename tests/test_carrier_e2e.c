#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
/* Regresi lapangan 2026-12-15: APK PR #4 + server PR #4 di by.U
 * mode AAAA manual tidak bisa konek sama sekali (handshake/enet
 * gagal ~65 dtk di server), padahal e2e lokal hijau. Kondisi
 * operator yang tidak dimodelkan e2e lama:
 *  - resolver menulis ulang/menolkan DNS ID respons,
 *  - EDNS dijepit resolver ke 1472,
 *  - respons wire >1400 B terfragmentasi/hilang di jalur seluler,
 *  - RTT besar + jitter + loss + duplikat (reorder alami).
 * Client+server asli lewat "operator" itu: dua tunnel AAAA
 * berurutan (seperti mode manual APK), handshake + echo stream
 * harus selesai jauh sebelum deadline 60 dtk APK. */
#include <arpa/inet.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "../src/dnstt_session.h"
#include "../src/dnstt_server.h"

static int fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", msg); fail = 1; } \
    else fprintf(stderr, "ok: %s\n", msg); \
} while (0)

static uint32_t rng_state = 20261215u;
static pthread_mutex_t rng_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t rnd(void) {
    pthread_mutex_lock(&rng_mu);
    rng_state = rng_state * 1664525u + 1013904223u;
    uint32_t v = rng_state >> 8;
    pthread_mutex_unlock(&rng_mu);
    return v;
}
static int rnd_pct(int pct) { return (int)(rnd() % 100) < pct; }

/* ===== antrean wire ===== */
#define WQ_MAX 1024
struct wq { pthread_mutex_t mu; pthread_cond_t cond;
            uint8_t *data[WQ_MAX]; size_t len[WQ_MAX];
            int head, tail, count; };
static void wq_init(struct wq *q) {
    memset(q, 0, sizeof *q);
    pthread_mutex_init(&q->mu, NULL);
    pthread_cond_init(&q->cond, NULL);
}
static int wq_push(struct wq *q, const uint8_t *d, size_t n) {
    pthread_mutex_lock(&q->mu);
    if (q->count >= WQ_MAX) { pthread_mutex_unlock(&q->mu); return -1; }
    uint8_t *cp = malloc(n); memcpy(cp, d, n);
    q->data[q->tail] = cp; q->len[q->tail] = n;
    q->tail = (q->tail + 1) % WQ_MAX; q->count++;
    pthread_cond_signal(&q->cond);
    pthread_mutex_unlock(&q->mu);
    return 0;
}
static int wq_pop(struct wq *q, uint8_t *out, size_t cap, int timeout_ms) {
    pthread_mutex_lock(&q->mu);
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    while (q->count == 0) {
        if (pthread_cond_timedwait(&q->cond, &q->mu, &ts) != 0) {
            pthread_mutex_unlock(&q->mu); return 0;
        }
    }
    size_t n = q->len[q->head]; if (n > cap) n = cap;
    memcpy(out, q->data[q->head], n);
    free(q->data[q->head]);
    q->head = (q->head + 1) % WQ_MAX; q->count--;
    pthread_mutex_unlock(&q->mu);
    return (int)n;
}

/* ===== operator: tunda/jitter/loss/dup/clamp/ID/fragmentasi ===== */
static struct wq q_c2s, q_s2c[2];
static long g_queries, g_responses, g_big_responses;
static long g_dup_a, g_a_nodata, g_a_leak, g_edns_clamped;
static int g_seen_aaaa[2]; /* respons AAAA pertama: sesudah ini data di respons A = bocor */
static pthread_mutex_t cnt_mu = PTHREAD_MUTEX_INITIALIZER;

struct delayed { uint8_t *data; size_t len; int to_server; int idx; };
static dnstt_server *g_sv;
static void *deliver(void *arg) {
    struct delayed *p = arg;
    int delay = (int)(rnd() % 701); /* 0..700 ms per arah */
    usleep((useconds_t)delay * 1000);
    if (p->to_server) {
        int token = p->idx;
        dnstt_server_input(g_sv, &token, sizeof token, p->data, p->len);
    } else {
        wq_push(&q_s2c[p->idx], p->data, p->len);
    }
    free(p->data); free(p);
    return NULL;
}
static void spawn_delayed(const uint8_t *d, size_t n, int to_server, int idx) {
    struct delayed *p = malloc(sizeof *p);
    p->data = malloc(n); memcpy(p->data, d, n);
    p->len = n; p->to_server = to_server; p->idx = idx;
    pthread_t th;
    if (pthread_create(&th, NULL, deliver, p) == 0) pthread_detach(th);
    else { free(p->data); free(p); }
}

struct pipe_tp { struct wq *in; int idx; };
static int tp_send(void *ctx, const uint8_t *w, size_t n) {
    struct pipe_tp *pt = ctx;
    pthread_mutex_lock(&cnt_mu); g_queries++; pthread_mutex_unlock(&cnt_mu);
    if (rnd_pct(15)) return 0; /* loss uplink */
    /* Resolver operator membatasi laju query agregat ~25/dtk.
     * Melewati batas = penalty box: SEMUA query dibuang 15 dtk
     * dan tiap query selama hukuman memperpanjangnya (perilaku
     * rate-limiter operator yang mengunci handshake 2026-12-15;
     * model lama yang hanya membuang kelebihan tidak bisa
     * mereproduksi kegagalan lapangan). */
    {
        static pthread_mutex_t rl_mu = PTHREAD_MUTEX_INITIALIZER;
        static double rl_tokens = 10;
        static uint32_t rl_last = 0;
        pthread_mutex_lock(&rl_mu);
        uint32_t now = dnstt_now_ms();
        if (rl_last) {
            rl_tokens += (now - rl_last) * 25.0 / 1000.0;
            if (rl_tokens > 10) rl_tokens = 10;
        }
        rl_last = now;
        static uint32_t blackhole_until = 0;
        int ok = rl_tokens >= 1;
        if (ok) rl_tokens -= 1;
        if (!ok || (int32_t)(now - blackhole_until) < 0) {
            blackhole_until = now + 15000;
            pthread_mutex_unlock(&rl_mu);
            return 0;
        }
        pthread_mutex_unlock(&rl_mu);
    }
    /* Jepit EDNS ke 1472 seperti resolver operator. OPT selalu
     * 11 byte terakhir wire; scan lama tidak pernah mencapainya
     * (i+11<n) jadi clamp tidak pernah jalan. */
    uint8_t *copy = malloc(n); memcpy(copy, w, n);
    if (n >= 11 && copy[n - 11] == 0 && copy[n - 10] == 0 &&
        copy[n - 9] == 41) {
        int sz = (copy[n - 8] << 8) | copy[n - 7];
        if (sz > 1472) {
            copy[n - 8] = 1472 >> 8; copy[n - 7] = 1472 & 0xff;
            pthread_mutex_lock(&cnt_mu); g_edns_clamped++;
            pthread_mutex_unlock(&cnt_mu);
        }
    }
    spawn_delayed(copy, n, 1, pt->idx);
    /* Resolver operator menggandakan query non-A jadi qtype A
     * qname identik (dual-stack prefetch, lapangan 2026-12-16:
     * semua sesi lahir mode=a lalu promosi). Salinan A balapan
     * dengan aslinya; respons A ditelan resolver di srv_send. */
    {
        size_t i = 12;
        while (i < n && copy[i]) i += (size_t)copy[i] + 1;
        if (i + 4 < n) {
            int qt = (copy[i + 1] << 8) | copy[i + 2];
            if (qt != 1) {
                uint8_t *dup = malloc(n); memcpy(dup, copy, n);
                dup[i + 1] = 0; dup[i + 2] = 1;
                pthread_mutex_lock(&cnt_mu); g_dup_a++;
                pthread_mutex_unlock(&cnt_mu);
                spawn_delayed(dup, n, 1, pt->idx);
                free(dup);
            }
        }
    }
    if (rnd_pct(5)) spawn_delayed(copy, n, 1, pt->idx); /* duplikat */
    free(copy);
    return 0;
}
static int tp_recv(void *ctx, uint8_t *w, size_t cap, int tmo) {
    struct pipe_tp *p = ctx;
    return wq_pop(p->in, w, cap, tmo);
}
static int srv_send(void *ctx, const void *addr, size_t addr_len,
                    const uint8_t *w, size_t n) {
    (void)ctx;
    int idx = (addr && addr_len == sizeof(int)) ? *(const int *)addr : 0;
    if (idx < 0 || idx > 1) idx = 0;
    /* Respons qtype A ditelan resolver (dia yang bertanya A,
     * klien AAAA tidak pernah melihatnya). Hitung NODATA murni
     * vs kebocoran data ke respons A sesudah promosi. */
    {
        size_t i = 12;
        while (i < n && w[i]) i += (size_t)w[i] + 1;
        if (i + 4 < n && w[i + 1] == 0 && w[i + 2] == 1) {
            int an = (w[6] << 8) | w[7];
            pthread_mutex_lock(&cnt_mu);
            if (an == 0 && (w[3] & 0x0f) == 0) g_a_nodata++;
            /* Sebelum promosi sesi lahir mode A: respons hello
             * format A sah. Bocor hanya bila data A muncul
             * sesudah respons AAAA pertama terlihat. */
            else if (an > 0 && g_seen_aaaa[idx]) g_a_leak++;
            pthread_mutex_unlock(&cnt_mu);
            return 0;
        }
    }
    pthread_mutex_lock(&cnt_mu);
    g_seen_aaaa[idx] = 1;
    g_responses++;
    if (n > 1232) g_big_responses++;
    pthread_mutex_unlock(&cnt_mu);
    if (rnd_pct(15)) return 0;               /* loss downlink */
    if (n > 1232 && rnd_pct(80)) return 0;   /* fragmentasi seluler */
    uint8_t *copy = malloc(n); memcpy(copy, w, n);
    copy[0] = 0; copy[1] = 0;                /* DNS ID ditulis ulang */
    spawn_delayed(copy, n, 0, idx);
    free(copy);
    return 0;
}

/* ===== echo upstream ===== */
static void *echo_conn(void *arg) {
    int fd = (int)(long)arg;
    uint8_t buf[8192];
    /* Pola TLS asimetris: awalan "ASYM" + total 1024 B naik,
     * balas 4096 B turun (ServerHello+sertifikat). */
    ssize_t first = read(fd, buf, sizeof buf);
    if (first >= 4 && memcmp(buf, "ASYM", 4) == 0) {
        size_t got = (size_t)first;
        while (got < 1024) {
            ssize_t n = read(fd, buf + got, 1024 - got);
            if (n <= 0) { close(fd); return NULL; }
            got += (size_t)n;
        }
        static uint8_t out[4096];
        for (int i = 0; i < 4096; i++) out[i] = (uint8_t)(i * 31 + 7);
        size_t off = 0;
        while (off < sizeof out) {
            ssize_t w = write(fd, out + off, sizeof out - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        char sink[256];
        while (read(fd, sink, sizeof sink) > 0) {}
        close(fd);
        return NULL;
    }
    if (first > 0) {
        size_t off = 0;
        while (off < (size_t)first) {
            ssize_t w = write(fd, buf + off, (size_t)first - off);
            if (w <= 0) { close(fd); return NULL; }
            off += (size_t)w;
        }
    } else if (first <= 0) { close(fd); return NULL; }
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n <= 0) break;
        size_t off = 0;
        while (off < (size_t)n) {
            ssize_t w = write(fd, buf + off, (size_t)n - off);
            if (w <= 0) goto out;
            off += (size_t)w;
        }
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
        if (pthread_create(&t, NULL, echo_conn, (void *)(long)c) == 0)
            pthread_detach(t);
        else close(c);
    }
    return NULL;
}

static dnstt_enet_stream *g_bulk_st;
static void *bulk_writer(void *arg) {
    (void)arg;
    static uint8_t buf[4096];
    memset(buf, 'x', sizeof buf);
    /* Trafik bulk tunnel 0 (aplikasi HP) berjalan saat tunnel 1
     * handshake: inilah yang dulu memicu banjir query. */
    for (int i = 0; i < 2000; i++)
        if (dnstt_enet_write(g_bulk_st, buf, sizeof buf) != 0) break;
    return NULL;
}
int main(void) {
    uint8_t psk[32];
    for (int i = 0; i < 32; i++) psk[i] = (uint8_t)(i * 7 + 1);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1; setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons(19101);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (bind(lfd, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(lfd, 16) != 0) { perror("echo listen"); return 1; }
    pthread_t eth;
    pthread_create(&eth, NULL, echo_main, (void *)(long)lfd);
    pthread_detach(eth);

    wq_init(&q_c2s); wq_init(&q_s2c[0]); wq_init(&q_s2c[1]);
    dnstt_server_transport stransport = { NULL, srv_send };
    g_sv = dnstt_server_new(&stransport, "ns2.embeng.biz.id", psk,
                            "127.0.0.1:19101", DNSTT_MODE_AUTO, 4096);
    if (!g_sv) { fprintf(stderr, "server_new gagal\n"); return 1; }

    dnstt_enet_set_tunnel_count(2);
    for (int t = 0; t < 2; t++) {
        static struct pipe_tp ptps[2];
        ptps[t].in = &q_s2c[t]; ptps[t].idx = t;
        dnstt_dns_transport tp = { &ptps[t], tp_send, tp_recv };
        dnstt_session *s = dnstt_session_new(&tp, "ns2.embeng.biz.id", 132);
        if (!s) { CHECK(0, "session_new"); return 1; }
        dnstt_session_set_mode(s, DNSTT_MODE_AAAA);
        uint32_t t0 = dnstt_now_ms();
        dnstt_enet_session *ks = dnstt_session_connect_timeout(s, psk, 30000);
        uint32_t hs = dnstt_now_ms() - t0;
        fprintf(stderr, "tunnel %d handshake %s in %u ms\n", t,
                ks ? "OK" : "FAIL", hs);
        CHECK(ks != NULL, "handshake AAAA lewat operator selesai");
        if (!ks) return 1;
        CHECK(hs < 25000, "handshake jauh sebelum deadline APK 60 dtk");

        dnstt_enet_stream *st = dnstt_enet_open_stream(ks);
        CHECK(st != NULL, "open stream");
        if (!st) return 1;
        const char *msg = "halo-embeng-1234";
        t0 = dnstt_now_ms();
        CHECK(dnstt_enet_write(st, (const uint8_t *)msg, 16) == 0,
              "write stream");
        uint8_t buf[16]; size_t got = 0;
        while (got < 16 && dnstt_now_ms() - t0 < 30000) {
            long n = dnstt_enet_read_some_timeout(
                st, buf + got, 16 - got, 1000);
            if (n > 0) got += (size_t)n;
            else if (n == 0) break;
        }
        uint32_t echo_ms = dnstt_now_ms() - t0;
        fprintf(stderr, "tunnel %d echo %zu/16 in %u ms\n", t, got, echo_ms);
        CHECK(got == 16 && memcmp(buf, msg, 16) == 0, "echo utuh");
        if (t == 1) {
            /* Asimetris TLS di tunnel kedua selagi tunnel 0 bulk:
             * 1024 B naik (ClientHello), 4096 B turun, RTT/loss
             * operator. Dulu hanya echo 16 B yang diuji — payload
             * nyata tidak pernah terbukti lewat jalur ini. */
            dnstt_enet_stream *as = dnstt_enet_open_stream(ks);
            CHECK(as != NULL, "open stream asimetris");
            static uint8_t hello[1024];
            memcpy(hello, "ASYM", 4);
            for (int i = 4; i < 1024; i++) hello[i] = (uint8_t)(i * 17 + 3);
            t0 = dnstt_now_ms();
            CHECK(dnstt_enet_write(as, hello, sizeof hello) == 0,
                  "write ClientHello 1024");
            static uint8_t down[4096]; size_t dgot = 0;
            while (dgot < sizeof down && dnstt_now_ms() - t0 < 45000) {
                long n = dnstt_enet_read_some_timeout(
                    as, down + dgot, sizeof down - dgot, 1000);
                if (n > 0) dgot += (size_t)n;
                else if (n == 0) break;
            }
            uint32_t asym_ms = dnstt_now_ms() - t0;
            int pattern_ok = dgot == sizeof down;
            for (int i = 0; pattern_ok && i < 4096; i++)
                if (down[i] != (uint8_t)(i * 31 + 7)) pattern_ok = 0;
            fprintf(stderr, "asimetris 1024->4096: %zu/4096 in %u ms\n",
                    dgot, asym_ms);
            CHECK(pattern_ok, "ServerHello 4096 utuh lewat operator");
            CHECK(asym_ms < 45000, "asimetris selesai sebelum timeout aplikasi");
        }
        if (t == 0) {
            g_bulk_st = st;
            pthread_t bt;
            pthread_create(&bt, NULL, bulk_writer, NULL);
            pthread_detach(bt);
        }
        CHECK(echo_ms < 25000, "echo jauh sebelum deadline");
    }
    fprintf(stderr, "queries=%ld responses=%ld big=%ld dup_a=%ld nodata=%ld leak=%ld clamped=%ld\n",
            g_queries, g_responses, g_big_responses, g_dup_a,
            g_a_nodata, g_a_leak, g_edns_clamped);
    CHECK(g_big_responses == 0,
          "respons AAAA tidak melebihi 1232 B (anti-fragmentasi)");
    CHECK(g_queries < 900, "query tidak banjir tak terkendali");
    CHECK(g_edns_clamped > 0, "clamp EDNS 1472 benar-benar jalan");
    CHECK(g_dup_a > 0, "duplikat qtype A resolver termodelkan");
    CHECK(g_a_nodata > 0, "duplikat A dijawab NODATA");
    CHECK(g_a_leak == 0, "data tidak bocor ke respons A");
    if (fail) { fprintf(stderr, "test_carrier_e2e GAGAL\n"); return 1; }
    fprintf(stderr, "test_carrier_e2e OK\n");
    return 0;
}
