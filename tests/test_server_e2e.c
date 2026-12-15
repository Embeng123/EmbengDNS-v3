#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
/* Tes ujung-ke-ujung Tahap 8: client embengdns asli (dnstt_session)
 * lawan inti server asli (dnstt_server) lewat transport pipa berisi
 * wire DNS asli; upstream server = echo TCP lokal. Membuktikan rantai
 * penuh server: parse query -> sesi KCP -> PSK responder -> enet
 * server -> relay TCP -> bundel response per mode. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "../src/dnstt_session.h"
#include "../src/dnstt_server.h"
#include "../src/dnstt_psk.h"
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
/* ================= transport ================= */
struct pipe_tp { struct wq *out, *in; };
static int tp_send(void *ctx, const uint8_t *w, size_t n) { struct pipe_tp *p = ctx; return wq_push(p->out, w, n); }
static int tp_recv(void *ctx, uint8_t *w, size_t cap, int tmo) { struct pipe_tp *p = ctx; return wq_pop(p->in, w, cap, tmo); }
struct srv_tp { struct wq *out; size_t max_wire; };
static int srv_send(void *ctx, const void *addr, size_t addr_len, const uint8_t *w, size_t n) {
    (void)addr; (void)addr_len;
    struct srv_tp *p = ctx;
    if (n > p->max_wire) p->max_wire = n;
    return wq_push(p->out, w, n);
}
/* ================= echo upstream ================= */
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
/* ================= forwarder lokal client ================= */
static dnstt_enet_session *g_smux;
struct conn_ctx { int fd; dnstt_enet_stream *st; };
static void *stream_to_tcp(void *arg) {
    struct conn_ctx *c = arg;
    uint8_t buf[16384];
    for (;;) {
        long n = dnstt_enet_read_some(c->st, buf, sizeof buf);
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
    c->st = dnstt_enet_open_stream(g_smux);
    if (!c->st) { close(c->fd); free(c); return NULL; }
    pthread_t t; pthread_create(&t, NULL, stream_to_tcp, c); pthread_detach(t);
    uint8_t buf[16384];
    for (;;) {
        ssize_t n = read(c->fd, buf, sizeof buf);
        if (n <= 0) break;
        if (dnstt_enet_write(c->st, buf, (size_t)n) != 0) break;
    }
    dnstt_enet_close_stream(c->st);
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
/* ================= pompa query client -> server ================= */
/* Daftar QTYPE yang dibuang pompa (meniru resolver operator yang
 * memblokir tipe tertentu, mis. XL membuang TXT). Diatur per putaran
 * sebelum pump dibuat; tiap putaran jalan di proses anak sendiri. */
static const uint16_t *g_drop_qtypes = NULL;
static int g_n_drop = 0;
static int qtype_of(const uint8_t *wire, size_t n) {
    if (n < 14) return -1;
    size_t o = 12;  /* lewati header, lalu label nama */
    while (o < n) { uint8_t l = wire[o]; if (l == 0) { o++; break; } o += 1 + (size_t)l; }
    if (o + 2 > n) return -1;
    return (wire[o] << 8) | wire[o+1];
}
struct pump_ctx { struct wq *in; dnstt_server *sv; };
static void *pump_main_fn(void *arg) {
    struct pump_ctx *pc = arg;
    uint8_t wire[8192];
    int token = 1;
    for (;;) {
        int n = wq_pop(pc->in, wire, sizeof wire, 200);
        if (n <= 0) continue;
        int qt = qtype_of(wire, (size_t)n);
        for (int i = 0; i < g_n_drop; i++)
            if (qt == g_drop_qtypes[i]) { qt = -2; break; }
        if (qt == -2) continue;  /* dibuang resolver: server tak pernah lihat */
        dnstt_server_input(pc->sv, &token, sizeof token, wire, (size_t)n);
    }
    return NULL;
}
/* ================= satu putaran tes ================= */
static int hexval(char c) { return c <= '9' ? c - '0' : c <= 'f' ? c - 'a' + 10 : c - 'A' + 10; }
static void unhex(const char *s, uint8_t *out, size_t n) { for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(hexval(s[2*i]) * 16 + hexval(s[2*i+1])); }

static int run_once_srv(dnstt_mode srv_mode, dnstt_mode mode, const char *name, const uint8_t priv[32], const uint8_t pub[32]);
static int run_once(dnstt_mode mode, const char *name, const uint8_t priv[32], const uint8_t pub[32]) {
    return run_once_srv(mode, mode, name, priv, pub);
}

static int run_once_srv(dnstt_mode srv_mode, dnstt_mode mode, const char *name, const uint8_t priv[32], const uint8_t pub[32]) {
    g_drop_qtypes = NULL; g_n_drop = 0;  /* putaran mode biasa: tidak ada yang dibuang */
    static struct wq q_c2s, q_s2c;
    wq_init(&q_c2s); wq_init(&q_s2c);
    struct srv_tp stp = { &q_s2c };
    dnstt_server_transport transport = { &stp, srv_send };
    dnstt_server *sv = dnstt_server_new(&transport, "t.example.com", priv, "127.0.0.1:19001", srv_mode, 1232);
    if (!sv) { printf("[%s] GAGAL buat server\n", name); return 1; }
    struct pump_ctx pc = { &q_c2s, sv };
    pthread_t pt;
    pthread_create(&pt, NULL, pump_main_fn, &pc);
    struct pipe_tp ptp = { &q_c2s, &q_s2c };
    dnstt_dns_transport tp = { &ptp, tp_send, tp_recv };
    /* Client asli: query A/AAAA harus PENDEK (MTU 80) — jawaban untuk
     * query panjang hilang di DNS operator XL. */
    int cmtu = (mode == DNSTT_MODE_A || mode == DNSTT_MODE_AAAA) ? 80 : -1;
    dnstt_session *sess = dnstt_session_new(&tp, "t.example.com", cmtu);
    if (!sess) { printf("[%s] GAGAL buat sesi client\n", name); return 1; }
    if (mode != DNSTT_MODE_TXT) dnstt_session_set_mode(sess, mode);
    g_smux = dnstt_session_connect(sess, pub);
    if (!g_smux) { printf("[%s] GAGAL handshake client\n", name); return 1; }
    printf("[%s] handshake client <-> embengdns-server: OK\n", name);
    int lfd = tcp_listen(18082);
    if (lfd < 0) { printf("[%s] GAGAL listen lokal\n", name); return 1; }
    pthread_t at;
    pthread_create(&at, NULL, accept_main, (void *)(long)lfd);
    int c1 = tcp_connect_local(18082);
    if (c1 < 0) { printf("[%s] GAGAL connect lokal\n", name); return 1; }
    const char *m = "halo dari client, lewat embengdns-server (C)!";
    if (write_all_fd(c1, (const uint8_t *)m, strlen(m)) != 0) { printf("[%s] GAGAL tulis\n", name); return 1; }
    uint8_t buf[8192];
    if (read_exact_fd(c1, buf, strlen(m)) != 0 || memcmp(buf, m, strlen(m)) != 0) { printf("[%s] GAGAL echo kecil\n", name); return 1; }
    printf("[%s] echo pesan pendek lewat relay upstream: OK\n", name);
    static uint8_t big[20000], back[20000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 13 + 5);
    if (write_all_fd(c1, big, sizeof big) != 0) { printf("[%s] GAGAL tulis besar\n", name); return 1; }
    if (read_exact_fd(c1, back, sizeof back) != 0 || memcmp(big, back, sizeof big) != 0) { printf("[%s] GAGAL echo 20000 byte\n", name); return 1; }
    printf("[%s] echo 20000 byte: OK\n", name);
    /* Regresi pecah-balasan (2026-12-08): dulu server membangun response
     * sampai 2730 byte lalu memotongnya ke batas (TC) — frame KCP rusak,
     * handshake SSH di jalur operator jadi timeout. Sekarang response
     * TIDAK BOLEH melebihi batas: anggaran payload = EDNS yang
     * diiklankan client (4096, v1-speed), ditambah overhead wire
     * (header 12 + question sampai ~259 + RR 12 + OPT 11 + byte
     * panjang string TXT ~17) = 4096 + 512. MTU (ukuran segmen KCP)
     * TXT/ATXT tetap dibatasi max_udp server (1232), tapi wire
     * respons diatur anggaran EDNS, bukan MTU. */
    int wire_limit = DNSTT_EDNS_MAX + 512;
    printf("[%s] response server terbesar: %zu byte (batas %d)\n", name, stp.max_wire, wire_limit);
    if (stp.max_wire > (size_t)wire_limit) { printf("[%s] GAGAL: response melebihi batas\n", name); return 1; }
    /* Regresi extra polls: tiap jawaban berisi data memicu 1 query
     * tambahan, jadi in-flight tertinggi harus di atas 1 (dulu
     * client kirim satu-satu). Ambang 3: sejak server menjawab
     * lebih cepat (tahan maks 50 ms, dulu 150 ms) respons pulang
     * sebelum pipeline menumpuk, jadi in-flight puncak yang
     * sehat memang lebih rendah — yang diuji extra poll jalan,
     * bukan menumpuknya antrean. */
    int mif = dnstt_session_max_in_flight(sess);
    printf("[%s] in-flight tertinggi client: %d\n", name, mif);
    if (mif < 3) { printf("[%s] GAGAL: extra polls tidak jalan (in-flight %d)\n", name, mif); return 1; }
    close(c1);
    close(lfd);
    dnstt_server_free(sv);
    return 0;
}

/* ================= tes auto-trial ================= */
/* expect_mode = DNSTT_MODE_AUTO berarti trial harus GAGAL semua. */
static int run_trial(const uint16_t *drop, int n_drop, const dnstt_mode *order, int n_order,
                     uint32_t trial_ms, dnstt_mode expect_mode, int expect_stopped,
                     const char *name, const uint8_t priv[32], const uint8_t pub[32]) {
    g_drop_qtypes = drop; g_n_drop = n_drop;
    static struct wq q_c2s, q_s2c;
    wq_init(&q_c2s); wq_init(&q_s2c);
    struct srv_tp stp = { &q_s2c };
    dnstt_server_transport transport = { &stp, srv_send };
    dnstt_server *sv = dnstt_server_new(&transport, "t.example.com", priv, "127.0.0.1:19001", DNSTT_MODE_AUTO, 1232);
    if (!sv) { printf("[%s] GAGAL buat server\n", name); return 1; }
    struct pump_ctx pc = { &q_c2s, sv };
    pthread_t pt;
    pthread_create(&pt, NULL, pump_main_fn, &pc);
    struct pipe_tp ptp = { &q_c2s, &q_s2c };
    dnstt_dns_transport tp = { &ptp, tp_send, tp_recv };
    dnstt_mode won = DNSTT_MODE_AUTO;
    dnstt_enet_session *enet = NULL;
    int stopped = 0;
    dnstt_session *sess = dnstt_session_connect_auto(&tp, "t.example.com", pub, order, n_order, trial_ms, &won, &enet, &stopped);
    if (expect_mode == DNSTT_MODE_AUTO) {
        if (sess || enet) { printf("[%s] GAGAL: trial seharusnya gagal semua\n", name); return 1; }
        if (stopped != expect_stopped) { printf("[%s] GAGAL: stopped=%d, harap %d\n", name, stopped, expect_stopped); return 1; }
        printf("[%s] trial gagal semua (stopped=%d): OK\n", name, stopped);
        return 0;
    }
    if (!sess || !enet) { printf("[%s] GAGAL: trial tidak dapat sesi\n", name); return 1; }
    if (won != expect_mode) { printf("[%s] GAGAL: mode menang %s, harap %s\n", name, dnstt_mode_name(won), dnstt_mode_name(expect_mode)); return 1; }
    printf("[%s] trial menang mode %s: OK\n", name, dnstt_mode_name(won));
    /* Echo kecil lewat sesi hasil trial: membuktikan sesi itu benar-benar jalan. */
    g_smux = enet;
    int lfd = tcp_listen(18082);
    if (lfd < 0) { printf("[%s] GAGAL listen lokal\n", name); return 1; }
    pthread_t at;
    pthread_create(&at, NULL, accept_main, (void *)(long)lfd);
    int c1 = tcp_connect_local(18082);
    if (c1 < 0) { printf("[%s] GAGAL connect lokal\n", name); return 1; }
    const char *m = "halo lewat trial!";
    if (write_all_fd(c1, (const uint8_t *)m, strlen(m)) != 0) { printf("[%s] GAGAL tulis\n", name); return 1; }
    uint8_t buf[8192];
    if (read_exact_fd(c1, buf, strlen(m)) != 0 || memcmp(buf, m, strlen(m)) != 0) { printf("[%s] GAGAL echo trial\n", name); return 1; }
    printf("[%s] echo lewat sesi trial: OK\n", name);
    close(c1);
    close(lfd);
    dnstt_server_free(sv);
    return 0;
}

/* ================= tes penghitung byte per-stream ================= */
/* Putaran khusus (diagnostik 2026-12-09): satu stream echo 45 + 20000
 * byte, dibiarkan terbuka 11 detik (snapshot 10 detik harus muncul),
 * lalu ditutup. Dijalankan di proses anak dengan stderr dialihkan ke
 * pipa supaya parent bisa memeriksa baris log "hidup:" dan "selesai:"
 * beserta angkanya. Naik = byte client->upstream, turun = byte
 * upstream->client; echo upstream mengembalikan persis yang diterima,
 * jadi keduanya harus 20045. */
static int run_counter_child(const uint8_t priv[32], const uint8_t pub[32]) {
    static struct wq q_c2s, q_s2c;
    wq_init(&q_c2s); wq_init(&q_s2c);
    struct srv_tp stp = { &q_s2c, 0 };
    dnstt_server_transport transport = { &stp, srv_send };
    dnstt_server *sv = dnstt_server_new(&transport, "t.example.com", priv, "127.0.0.1:19001", DNSTT_MODE_TXT, 1232);
    if (!sv) { printf("[counter] GAGAL buat server\n"); return 1; }
    struct pump_ctx pc = { &q_c2s, sv };
    pthread_t pt;
    pthread_create(&pt, NULL, pump_main_fn, &pc);
    struct pipe_tp ptp = { &q_c2s, &q_s2c };
    dnstt_dns_transport tp = { &ptp, tp_send, tp_recv };
    dnstt_session *sess = dnstt_session_new(&tp, "t.example.com", -1);
    if (!sess) { printf("[counter] GAGAL buat sesi client\n"); return 1; }
    g_smux = dnstt_session_connect(sess, pub);
    if (!g_smux) { printf("[counter] GAGAL handshake client\n"); return 1; }
    int lfd = tcp_listen(18082);
    if (lfd < 0) { printf("[counter] GAGAL listen lokal\n"); return 1; }
    pthread_t at;
    pthread_create(&at, NULL, accept_main, (void *)(long)lfd);
    int c1 = tcp_connect_local(18082);
    if (c1 < 0) { printf("[counter] GAGAL connect lokal\n"); return 1; }
    const char *m = "halo dari client, lewat embengdns-server (C)!";
    if (write_all_fd(c1, (const uint8_t *)m, strlen(m)) != 0) { printf("[counter] GAGAL tulis\n"); return 1; }
    uint8_t buf[8192];
    if (read_exact_fd(c1, buf, strlen(m)) != 0 || memcmp(buf, m, strlen(m)) != 0) { printf("[counter] GAGAL echo kecil\n"); return 1; }
    static uint8_t big[20000], back[20000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 13 + 5);
    if (write_all_fd(c1, big, sizeof big) != 0) { printf("[counter] GAGAL tulis besar\n"); return 1; }
    if (read_exact_fd(c1, back, sizeof back) != 0 || memcmp(big, back, sizeof big) != 0) { printf("[counter] GAGAL echo 20000 byte\n"); return 1; }
    printf("[counter] echo 20045 byte bolak-balik: OK, stream dibiarkan terbuka 11 detik\n");
    fflush(stdout);
    sleep(11);   /* snapshot 10 detik harus muncul selama stream terbuka */
    close(c1);
    sleep(2);    /* beri waktu server mencatat "selesai" */
    close(lfd);
    dnstt_server_free(sv);
    return 0;
}

int main(void) {
    uint8_t priv[32], pub[32];
    unhex("9ef2d8d8a76a79f4c13cd8600ebfe91f9c351daa79363743d3407c2237011262", priv, 32);
    memcpy(pub, priv, 32); /* PSK sama dua sisi */
    int efd = tcp_listen(19001);
    if (efd < 0) { printf("GAGAL listen echo\n"); return 1; }
    pthread_t et;
    pthread_create(&et, NULL, echo_main, (void *)(long)efd);
    /* Tiap mode jalan di proses anak sendiri: sesi client & server
     * menelurkan banyak thread latar yang tidak berhenti bersih, jadi
     * isolasi proses adalah cara aman menjalankan beberapa putaran. */
    /* "atxt via auto" SENGAJA DIHAPUS (Tahap 9): query ATXT dan AAAA
     * identik di wire (sama-sama QTYPE 28, qname sama) — server auto
     * tidak bisa membedakannya, dan sejak Tahap 9 QTYPE 28 di auto
     * berarti AAAA asli. ATXT hanya jalan lawan server tetap
     * -mode atxt (putaran "atxt" di atas). Konsekuensi deploy: APK
     * lama yang memakai mode ATXT akan putus lawan server auto baru —
     * APK baru (mode AAAA + trial) harus disebar bersamaan. */
    const struct { dnstt_mode srv; dnstt_mode mode; const char *name; } runs[18] = {
        { DNSTT_MODE_TXT, DNSTT_MODE_TXT, "txt" }, { DNSTT_MODE_NS, DNSTT_MODE_NS, "2/NS" },
        { DNSTT_MODE_CNAME, DNSTT_MODE_CNAME, "5/CNAME" },
        { DNSTT_MODE_ATXT, DNSTT_MODE_ATXT, "atxt" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_A, "1/A via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_AAAA, "28/AAAA via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_NULL, "10/NULL via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_OPENPGPKEY, "61/OPENPGPKEY via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_HTTPS, "65/HTTPS via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_CAA, "257/CAA raw via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_CAA_B32, "257/CAA lama via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_URI, "256/URI raw via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_URI_B32, "256/URI lama via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_SPF, "99/SPF via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_MX, "15/MX ringan via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_SRV, "33/SRV ringan via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_PTR, "12/PTR ringan via auto" },
        { DNSTT_MODE_AUTO, DNSTT_MODE_NAPTR, "35/NAPTR ringan via auto" },
    };
    int fails = 0;
    for (int i = 0; i < 18; i++) {
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            int rc = run_once_srv(runs[i].srv, runs[i].mode, runs[i].name, priv, pub);
            fflush(stdout);
            _exit(rc);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) fails++;
    }
    /* Auto-trial: tiap kasus jalan di proses anak sendiri (alasan sama
     * seperti putaran mode). trial_ms 2000: handshake lewat pipa lokal
     * selesai jauh di bawah 1 detik bila tipenya lolos; tipe yang
     * dibuang gagal tepat di batas waktu. */
    /* Urutan trial baku: TXT -> OPENPGPKEY -> HTTPS -> NULL ->
     * CAA -> URI -> SPF -> DNSKEY. SPF tetap di belakang untuk
     * operator yang hanya meloloskan SPF+CAA. Mode ingatan di
     * luar trial (mis. CNAME lama) tetap dicoba dulu. */
    static const dnstt_mode order_std[] = { DNSTT_MODE_TXT, DNSTT_MODE_OPENPGPKEY,
                                            DNSTT_MODE_HTTPS, DNSTT_MODE_NULL,
                                            DNSTT_MODE_CAA, DNSTT_MODE_URI,
                                            DNSTT_MODE_SPF, DNSTT_MODE_DNSKEY };
    static const dnstt_mode order_cname_first[] = { DNSTT_MODE_CNAME, DNSTT_MODE_TXT,
                                                    DNSTT_MODE_OPENPGPKEY, DNSTT_MODE_HTTPS,
                                                    DNSTT_MODE_NULL, DNSTT_MODE_CAA,
                                                    DNSTT_MODE_URI, DNSTT_MODE_SPF,
                                                    DNSTT_MODE_DNSKEY };
    static const uint16_t drop_txt[] = { 16 };
    static const uint16_t drop_to_caa[] = { 16, 61, 65, 10 };
    static const uint16_t drop_to_spf[] = { 16, 61, 65, 10, 257, 256 };
    static const uint16_t drop_all[] = { 16, 61, 65, 10, 257, 256, 99, 48 };
    const struct {
        const uint16_t *drop; int n_drop; const dnstt_mode *order; int n_order;
        dnstt_mode expect; int expect_stopped; const char *name;
    } trials[5] = {
        { drop_txt, 1, order_std, 8, DNSTT_MODE_OPENPGPKEY, 0, "trial TXT dibuang -> OPENPGPKEY menang" },
        { drop_to_caa, 4, order_std, 8, DNSTT_MODE_CAA, 0, "trial s.d. NULL dibuang -> CAA menang" },
        { drop_to_spf, 6, order_std, 8, DNSTT_MODE_SPF, 0, "trial s.d. URI dibuang -> SPF menang" },
        { drop_all, 8, order_std, 8, DNSTT_MODE_AUTO, 0, "trial semua dibuang -> gagal" },
        { drop_txt, 1, order_cname_first, 9, DNSTT_MODE_CNAME, 0, "trial mode diingat (CNAME) dicoba dulu" },
    };
    for (int i = 0; i < 5; i++) {
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            int rc = run_trial(trials[i].drop, trials[i].n_drop, trials[i].order, trials[i].n_order,
                               2000, trials[i].expect, trials[i].expect_stopped, trials[i].name, priv, pub);
            fflush(stdout);
            _exit(rc);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) fails++;
    }
    /* Penghitung byte per-stream: proses anak, stderr dialihkan ke pipa. */
    {
        int pfd[2];
        if (pipe(pfd) != 0) { printf("GAGAL buat pipa counter\n"); fails++; }
        else {
            fflush(stdout);
            pid_t pid = fork();
            if (pid == 0) {
                close(pfd[0]);
                dup2(pfd[1], 2);
                close(pfd[1]);
                int rc = run_counter_child(priv, pub);
                fflush(stdout);
                _exit(rc);
            }
            close(pfd[1]);
            static char cap[65536];
            size_t cap_len = 0;
            for (;;) {
                if (cap_len >= sizeof cap - 1) break;
                ssize_t r = read(pfd[0], cap + cap_len, sizeof cap - 1 - cap_len);
                if (r <= 0) break;
                cap_len += (size_t)r;
            }
            cap[cap_len] = 0;
            close(pfd[0]);
            int status = 0;
            waitpid(pid, &status, 0);
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                printf("E2E SERVER: putaran counter GAGAL (exit)\n"); fails++;
            } else {
                int ok_hidup = 0, ok_selesai = 0;
                char *p = cap;
                while ((p = strstr(p, "hidup: naik ")) != NULL) {
                    unsigned long long up = 0, down = 0; unsigned un = 0, re = 0;
                    if (sscanf(p, "hidup: naik %llu B, turun %llu B (enet unacked %u, retrans %u)",
                               &up, &down, &un, &re) == 4 && up == 20045 && down == 20045) ok_hidup = 1;
                    p += 11;
                }
                p = cap;
                while ((p = strstr(p, "selesai: naik ")) != NULL) {
                    unsigned long long up = 0, down = 0;
                    if (sscanf(p, "selesai: naik %llu B, turun %llu B", &up, &down) == 2
                        && up == 20045 && down == 20045) ok_selesai = 1;
                    p += 13;
                }
                printf("[counter] snapshot hidup 20045/20045: %s, log selesai 20045/20045: %s\n",
                       ok_hidup ? "OK" : "TIDAK KETEMU", ok_selesai ? "OK" : "TIDAK KETEMU");
                if (!ok_hidup || !ok_selesai) {
                    printf("--- log server putaran counter ---\n%s\n--- akhir log ---\n", cap);
                    fails++;
                }
            }
        }
    }
    if (fails) { printf("E2E SERVER: %d PUTARAN GAGAL\n", fails); return 1; }
    printf("SEMUA TEST E2E SERVER LULUS\n");
    return 0;
}
