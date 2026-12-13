#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
/* Tes stres teardown server (2026-12-08, perbaikan crash SIGSEGV):
 * Banyak sesi dibuka lalu server dimatikan mendadak (dnstt_server_free
 * -> session_kill dari thread lain) saat sesi berada di tengah
 * handshake Noise, saat stream aktif mengalirkan data, dan saat sesi
 * hanya handshake lalu idle. Inilah skenario crash lapangan (3x
 * SIGSEGV, terakhir 2026-12-08 12:35 saat handshake NULL): race
 * teardown lama membebaskan KCP/Noise di bawah thread yang masih
 * memakainya. Tes satu-sesi (test_server_e2e) TIDAK menangkap race
 * ini — tes ini syarat kelulusan perbaikan.
 *
 * Tiap iterasi jalan di proses anak sendiri (fork): bila server crash
 * (SIGSEGV/SIGABRT) atau menggantung, anak mati/timeout dan induk
 * menghitungnya gagal. Transport pipa berisi wire DNS asli, upstream
 * echo TCP lokal — sama seperti test_server_e2e. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <signal.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <time.h>
#include "../src/dnstt_session.h"
#include "../src/dnstt_server.h"
#include "../src/dnstt_noise.h"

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

/* ================= pipa per client (tanpa cross-talk) ================= */
#define MAX_CLIENTS 8
struct client_pipe { struct wq c2s, s2c; int id; };
static struct client_pipe g_clients[MAX_CLIENTS];
static volatile int g_pump_stop = 0;   /* 1 = pompa berhenti memberi makan server (handshake macet) */
static dnstt_server *g_sv = NULL;
static int g_n_clients = 0;

struct pipe_tp { struct client_pipe *cp; };
static int tp_send(void *ctx, const uint8_t *w, size_t n) { struct pipe_tp *p = ctx; return wq_push(&p->cp->c2s, w, n); }
static int tp_recv(void *ctx, uint8_t *w, size_t cap, int tmo) { struct pipe_tp *p = ctx; return wq_pop(&p->cp->s2c, w, cap, tmo); }
/* Transport server: token alamat = id client, supaya jawaban kembali
 * ke antrean client yang benar (bukan tercampur antar client). */
static int srv_send(void *ctx, const void *addr, size_t addr_len, const uint8_t *w, size_t n) {
    (void)ctx;
    if (addr_len < (int)sizeof(int)) return -1;
    int id = *(const int *)addr;
    if (id < 0 || id >= g_n_clients) return -1;
    return wq_push(&g_clients[id].s2c, w, n);
}
struct pump_ctx { struct client_pipe *cp; };
static void *pump_main_fn(void *arg) {
    struct pump_ctx *pc = arg;
    uint8_t wire[8192];
    for (;;) {
        int n = wq_pop(&pc->cp->c2s, wire, sizeof wire, 200);
        if (n <= 0) continue;
        if (g_pump_stop) continue;   /* dibuang: server tak pernah lihat (handshake macet) */
        dnstt_server_input(g_sv, &pc->cp->id, sizeof(int), wire, (size_t)n);
    }
    return NULL;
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

/* ================= forwarder lokal (1 client ber-stream) ================= */
static dnstt_smux_session *g_smux = NULL;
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

/* ================= connect client (di thread) ================= */
struct conn_arg { int id; dnstt_mode mode; const uint8_t *pub; dnstt_smux_session *smux; dnstt_session *sess; struct pipe_tp *ptp; };
static void *connect_thread(void *arg) {
    struct conn_arg *ca = arg;
    /* ptp HARUS di heap, bukan stack: thread recv/poll sesi client
     * memakai tp.ctx selama sesi hidup, dan connect_thread kembali
     * (di-join) sementara sesi masih dipakai skenario. Versi stack
     * = use-after-scope: recv thread membaca cp dari frame yang
     * sudah dipakai ulang -> SIGSEGV di tp_recv (15/20 iterasi).
     * Sengaja tidak di-free: anak fork _exit setelah skenario. */
    struct pipe_tp *ptp = malloc(sizeof *ptp);
    if (!ptp) return NULL;
    ptp->cp = &g_clients[ca->id];
    ca->ptp = ptp;
    dnstt_dns_transport tp = { ptp, tp_send, tp_recv };
    int cmtu = (ca->mode == DNSTT_MODE_A || ca->mode == DNSTT_MODE_AAAA) ? 80 : -1;
    dnstt_session *sess = dnstt_session_new(&tp, "t.example.com", cmtu);
    if (!sess) return NULL;
    if (ca->mode != DNSTT_MODE_TXT) dnstt_session_set_mode(sess, ca->mode);
    ca->sess = sess;
    ca->smux = dnstt_session_connect_timeout(sess, ca->pub, 10000);
    return NULL;
}
static void msleep(long ms) { struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L }; nanosleep(&ts, NULL); }
static int hexval(char c) { return c <= '9' ? c - '0' : c <= 'f' ? c - 'a' + 10 : c - 'A' + 10; }
static void unhex(const char *s, uint8_t *out, size_t n) { for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(hexval(s[2*i]) * 16 + hexval(s[2*i+1])); }

/* ================= setup per iterasi (di proses anak) ================= */
static int setup_server(const uint8_t priv[32], int n_clients) {
    g_n_clients = n_clients;
    g_pump_stop = 0;
    for (int i = 0; i < n_clients; i++) { wq_init(&g_clients[i].c2s); wq_init(&g_clients[i].s2c); g_clients[i].id = i; }
    dnstt_server_transport transport = { NULL, srv_send };
    /* max_udp 932 = nilai produksi VPS. */
    g_sv = dnstt_server_new(&transport, "t.example.com", priv, "127.0.0.1:19001", DNSTT_MODE_AUTO, 932);
    if (!g_sv) return -1;
    for (int i = 0; i < n_clients; i++) {
        struct pump_ctx *pc = malloc(sizeof *pc);
        pc->cp = &g_clients[i];
        pthread_t pt;
        if (pthread_create(&pt, NULL, pump_main_fn, pc) != 0) return -1;
        pthread_detach(pt);
    }
    return 0;
}
static int start_connects(struct conn_arg *cas, pthread_t *ths, int n, const uint8_t pub[32], const dnstt_mode *modes) {
    for (int i = 0; i < n; i++) {
        cas[i].id = i; cas[i].mode = modes[i]; cas[i].pub = pub; cas[i].smux = NULL; cas[i].sess = NULL; cas[i].ptp = NULL;
        if (pthread_create(&ths[i], NULL, connect_thread, &cas[i]) != 0) return -1;
    }
    return 0;
}
/* Tunggu semua connect selesai (dengan batas): 1 = semua dapat smux, 0 = ada yang gagal. */
static int join_connects(pthread_t *ths, struct conn_arg *cas, int n, long timeout_ms) {
    long waited = 0;
    for (int i = 0; i < n; i++) {
        /* connect_thread selalu kembali (timeout 10 detik di dalamnya);
         * join biasa cukup; timeout luar hanya pengaman. */
        (void)timeout_ms;
        pthread_join(ths[i], NULL);
        waited++;
    }
    (void)waited;
    for (int i = 0; i < n; i++) if (!cas[i].smux) return 0;
    return 1;
}

/* Skenario A: bunuh server saat handshake masih berjalan (pompa
 * dimatikan dulu supaya handshake macet di tengah jalan). */
static int scen_mid_handshake(const uint8_t priv[32], const uint8_t pub[32]) {
    static const dnstt_mode modes[4] = { DNSTT_MODE_TXT, DNSTT_MODE_NS, DNSTT_MODE_NULL, DNSTT_MODE_AAAA };
    if (setup_server(priv, 4) != 0) return 1;
    struct conn_arg cas[4]; pthread_t ths[4];
    if (start_connects(cas, ths, 4, pub, modes) != 0) return 1;
    msleep(80);              /* query pertama sudah sampai: sesi server dibuat, handshake jalan */
    g_pump_stop = 1;         /* bekukan pengiriman: handshake tidak pernah selesai */
    msleep(20);
    dnstt_server_free(g_sv); /* session_kill dari thread ini saat thread sesi di ks_read */
    msleep(500);             /* beri waktu thread sesi menyelesaikan teardown (UAF akan meledak di sini) */
    return 0;
}
/* Skenario B: bunuh server saat stream aktif mengalirkan echo 20 KB. */
static int scen_active_stream(const uint8_t priv[32], const uint8_t pub[32]) {
    static const dnstt_mode modes[2] = { DNSTT_MODE_TXT, DNSTT_MODE_NULL };
    if (setup_server(priv, 2) != 0) return 1;
    struct conn_arg cas[2]; pthread_t ths[2];
    if (start_connects(cas, ths, 2, pub, modes) != 0) return 1;
    if (!join_connects(ths, cas, 2, 10000)) return 1;
    g_smux = cas[0].smux;
    int lfd = tcp_listen(18082);
    if (lfd < 0) return 1;
    pthread_t at;
    pthread_create(&at, NULL, accept_main, (void *)(long)lfd);
    int c1 = tcp_connect_local(18082);
    if (c1 < 0) return 1;
    static uint8_t big[20000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 7 + 3);
    if (write_all_fd(c1, big, sizeof big) != 0) return 1;
    msleep(60);              /* echo 20 KB sedang mengalir lewat stream saat dibunuh */
    g_pump_stop = 1;
    dnstt_server_free(g_sv);
    msleep(500);
    close(c1); close(lfd);
    return 0;
}
/* Skenario C: bunuh server saat sesi hanya handshake lalu idle (tanpa stream). */
static int scen_idle(const uint8_t priv[32], const uint8_t pub[32]) {
    static const dnstt_mode modes[3] = { DNSTT_MODE_TXT, DNSTT_MODE_NS, DNSTT_MODE_NULL };
    if (setup_server(priv, 3) != 0) return 1;
    struct conn_arg cas[3]; pthread_t ths[3];
    if (start_connects(cas, ths, 3, pub, modes) != 0) return 1;
    if (!join_connects(ths, cas, 3, 10000)) return 1;
    msleep(100);             /* sesi idle, tanpa stream — kasus reaper membunuh sesi trial */
    g_pump_stop = 1;
    dnstt_server_free(g_sv);
    msleep(500);
    return 0;
}
/* Skenario D: 8 sesi campuran (mode + stream) dibunuh serentak. */
static int scen_many(const uint8_t priv[32], const uint8_t pub[32]) {
    static const dnstt_mode modes[8] = { DNSTT_MODE_TXT, DNSTT_MODE_NS, DNSTT_MODE_NULL, DNSTT_MODE_AAAA,
                                         DNSTT_MODE_TXT, DNSTT_MODE_CNAME, DNSTT_MODE_HTTPS, DNSTT_MODE_A };
    if (setup_server(priv, 8) != 0) return 1;
    struct conn_arg cas[8]; pthread_t ths[8];
    if (start_connects(cas, ths, 8, pub, modes) != 0) return 1;
    if (!join_connects(ths, cas, 8, 10000)) return 1;
    g_smux = cas[0].smux;
    int lfd = tcp_listen(18082);
    if (lfd < 0) return 1;
    pthread_t at;
    pthread_create(&at, NULL, accept_main, (void *)(long)lfd);
    int c1 = tcp_connect_local(18082);
    if (c1 < 0) return 1;
    const char *m = "halo stres";
    if (write_all_fd(c1, (const uint8_t *)m, strlen(m)) != 0) return 1;
    msleep(50);
    g_pump_stop = 1;
    dnstt_server_free(g_sv);
    msleep(500);
    close(c1); close(lfd);
    return 0;
}

static const char *scen_name(int s) {
    switch (s) {
    case 0: return "A bunuh saat handshake";
    case 1: return "B bunuh saat stream aktif";
    case 2: return "C bunuh saat idle";
    default: return "D bunuh 8 sesi";
    }
}
static int run_scen(int s, const uint8_t priv[32], const uint8_t pub[32]) {
    switch (s) {
    case 0: return scen_mid_handshake(priv, pub);
    case 1: return scen_active_stream(priv, pub);
    case 2: return scen_idle(priv, pub);
    default: return scen_many(priv, pub);
    }
}

int main(void) {
    uint8_t priv[32], pub[32];
    unhex("9ef2d8d8a76a79f4c13cd8600ebfe91f9c351daa79363743d3407c2237011262", priv, 32);
    if (dnstt_noise_pubkey_from_privkey(priv, pub) != 0) { printf("GAGAL derive pubkey\n"); return 1; }
    int efd = tcp_listen(19001);
    if (efd < 0) { printf("GAGAL listen echo\n"); return 1; }
    pthread_t et;
    pthread_create(&et, NULL, echo_main, (void *)(long)efd);
    const int NITER = 20;
    int fails = 0;
    for (int i = 0; i < NITER; i++) {
        int s = i % 4;
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            int rc = run_scen(s, priv, pub);
            fflush(stdout);
            _exit(rc);
        }
        /* Batas 30 detik per iterasi: bila anak menggantung (mis.
         * session_trampoline menunggu thread yang tak pernah selesai),
         * itu gagal — bukan lulus. */
        int status = 0, done = 0;
        for (int waited = 0; waited < 30000; waited += 50) {
            pid_t r = waitpid(pid, &status, WNOHANG);
            if (r == pid) { done = 1; break; }
            msleep(50);
        }
        if (!done) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            printf("[iter %2d %s] GAGAL: timeout 30 detik (menggantung)\n", i, scen_name(s));
            fails++;
            continue;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            if (WIFSIGNALED(status))
                printf("[iter %2d %s] GAGAL: anak mati sinyal %d (%s)\n", i, scen_name(s),
                       WTERMSIG(status), WTERMSIG(status) == SIGSEGV ? "SIGSEGV" : WTERMSIG(status) == SIGABRT ? "SIGABRT" : "?");
            else
                printf("[iter %2d %s] GAGAL: exit %d\n", i, scen_name(s), WEXITSTATUS(status));
            fails++;
        } else {
            printf("[iter %2d %s] OK\n", i, scen_name(s));
        }
        fflush(stdout);
    }
    if (fails) { printf("STRES TEARDOWN: %d/%d GAGAL\n", fails, NITER); return 1; }
    printf("SEMUA TES STRES TEARDOWN LULUS (%d iterasi)\n", NITER);
    return 0;
}
