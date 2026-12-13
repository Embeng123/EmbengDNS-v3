#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
/* Tes built-in SOCKS5 server (pengganti 3proxy) — EmbengDNS v3.
 *
 * 1. Unit lewat listener beneran di 127.0.0.1:0 (port bebas): greeting,
 *    CONNECT IPv4/domain/IPv6 ke echo server lokal, kasus gagal
 *    (metode tanpa no-auth, VER salah, CMD BIND/UDP ASSOCIATE, ATYP
 *    salah, tujuan ditolak, domain tak ter-resolve), pompa dua arah +
 *    half-close, dan bukti UDP MURNI (tidak ada layanan UDP di port
 *    listener; CMD UDP ASSOCIATE ditolak REP 7).
 * 2. TIDAK diuji di sini (butuh VPS/HP): dial relay stream server ke
 *    127.0.0.1:1080 — jalurnya kode yang sama dengan dial ke 3proxy
 *    hari ini (handle_stream di dnstt_server.c, tidak diubah), dan
 *    e2e biner + curl dilakukan terpisah sesudah build.
 *
 * UDP MURNI: modul dnstt_socks5.c hanya memakai SOCK_STREAM. Datagram
 * UDP aplikasi TIDAK PERNAH lewat modul ini — jalurnya datagram murni
 * frame 0x02 (marker d0): dnstt_dgram.c + dgram_handle_input /
 * dgram_recv_main di dnstt_server.c mengirim datagram utuh sebagai
 * paket UDP mentah (sendto/recvfrom), tanpa relay TCP/KCP dan tanpa
 * kirim-ulang level terowongan. Bukti tes jalur itu:
 * tests/test_dgram_server.c (fake transport mencatat datagram keluar
 * utuh). */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <errno.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include "../src/dnstt_socks5.h"

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("GAGAL: " __VA_ARGS__); printf("\n"); fails++; } \
} while (0)

static int g_echo_port = 0;   /* port echo server (dual-stack ::, V6ONLY=0) */
static int g_s5_port = 0;     /* port listener SOCKS5 under test */
static int g_have_v6 = 0;

/* ---------- echo server lokal (dual-stack bila bisa) ---------- */
static void *echo_conn(void *arg) {
    int fd = *(int *)arg; free(arg);
    uint8_t buf[8192];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n <= 0) break;
        size_t off = 0;
        while (off < (size_t)n) {
            ssize_t w = send(fd, buf + off, (size_t)n - off, 0);
            if (w <= 0) goto done;
            off += (size_t)w;
        }
    }
done:
    close(fd);
    return NULL;
}
static void *echo_main(void *arg) {
    (void)arg;
    int lfd = socket(AF_INET6, SOCK_STREAM, 0);
    int v6 = 1;
    if (lfd >= 0) {
        int zero = 0;
        setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
        struct sockaddr_in6 a; memset(&a, 0, sizeof a);
        a.sin6_family = AF_INET6; a.sin6_addr = in6addr_any; a.sin6_port = 0;
        if (bind(lfd, (struct sockaddr *)&a, sizeof a) != 0) { close(lfd); lfd = -1; v6 = 0; }
    } else v6 = 0;
    if (lfd < 0) {
        lfd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a; memset(&a, 0, sizeof a);
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0;
        if (bind(lfd, (struct sockaddr *)&a, sizeof a) != 0) { perror("echo bind"); exit(1); }
    }
    listen(lfd, 32);
    struct sockaddr_storage sa; socklen_t sl = sizeof sa;
    if (getsockname(lfd, (struct sockaddr *)&sa, &sl) == 0) {
        if (sa.ss_family == AF_INET6) g_echo_port = ntohs(((struct sockaddr_in6 *)&sa)->sin6_port);
        else g_echo_port = ntohs(((struct sockaddr_in *)&sa)->sin_port);
    }
    g_have_v6 = v6;
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) { if (errno == EINTR) continue; break; }
        int *pfd = malloc(sizeof *pfd); *pfd = cfd;
        pthread_t t;
        if (pthread_create(&t, NULL, echo_conn, pfd) == 0) pthread_detach(t);
        else { free(pfd); close(cfd); }
    }
    return NULL;
}

/* ---------- helper client SOCKS5 ---------- */
static int s5_connect(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t)g_s5_port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) { close(fd); return -1; }
    return fd;
}
static int read_exact(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}
static int write_all(int fd, const uint8_t *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = send(fd, buf + off, n - off, 0);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}
/* Greeting no-auth. Return 0 bila dibalas [5,0], -1 bila bukan. */
static int greet(int fd) {
    uint8_t g[3] = { 5, 1, 0 };
    if (write_all(fd, g, 3) != 0) return -1;
    uint8_t r[2];
    if (read_exact(fd, r, 2) != 0) return -1;
    return (r[0] == 5 && r[1] == 0) ? 0 : -1;
}
/* CONNECT IPv4 ke 127.0.0.1:port. Return kode REP (0 sukses) atau -1. */
static int connect_v4(int fd, uint16_t port) {
    uint8_t q[10] = { 5, 1, 0, 1, 127, 0, 0, 1, (uint8_t)(port >> 8), (uint8_t)(port & 0xff) };
    if (write_all(fd, q, 10) != 0) return -1;
    uint8_t r[10];
    if (read_exact(fd, r, 10) != 0) return -1;
    if (r[0] != 5) return -1;
    return r[1];
}
/* CONNECT domain. Return kode REP atau -1. */
static int connect_domain(int fd, const char *domain, uint16_t port) {
    size_t dl = strlen(domain);
    if (dl == 0 || dl > 255) return -2;   /* tak bisa diwakili field len 1 byte */
    size_t qlen = 7 + dl;
    uint8_t *q = malloc(qlen);
    if (!q) return -1;
    q[0] = 5; q[1] = 1; q[2] = 0; q[3] = 3; q[4] = (uint8_t)dl;
    memcpy(q + 5, domain, dl);
    q[5 + dl] = (uint8_t)(port >> 8); q[6 + dl] = (uint8_t)(port & 0xff);
    int rc = write_all(fd, q, qlen);
    free(q);
    if (rc != 0) return -1;
    uint8_t r[10];
    if (read_exact(fd, r, 10) != 0) return -1;
    if (r[0] != 5) return -1;
    return r[1];
}
/* Kirim payload lalu baca gema yang sama persis. Return 0 ok. */
static int echo_roundtrip(int fd, const uint8_t *pay, size_t len) {
    if (write_all(fd, pay, len) != 0) return -1;
    static uint8_t back[65536];
    size_t got = 0;
    while (got < len) {
        ssize_t r = recv(fd, back + got, len - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return memcmp(back, pay, len) == 0 ? 0 : -1;
}

static void test_connect_v4(void) {
    printf("== CONNECT IPv4 + pompa ==\n");
    int fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal");
    if (fd < 0) return;
    CHECK(greet(fd) == 0, "greeting no-auth ditolak");
    CHECK(connect_v4(fd, (uint16_t)g_echo_port) == 0, "CONNECT 127.0.0.1:echo gagal");
    static uint8_t pay[65536];
    for (size_t i = 0; i < sizeof pay; i++) pay[i] = (uint8_t)(i * 11 + 5);
    CHECK(echo_roundtrip(fd, (uint8_t *)"hello-socks5", 12) == 0, "gema kecil gagal");
    CHECK(echo_roundtrip(fd, pay, 4096) == 0, "gema 4K gagal");
    CHECK(echo_roundtrip(fd, pay, 65536) == 0, "gema 64K gagal (pompa)");
    close(fd);
}

static void test_connect_domain_v6(void) {
    printf("== CONNECT domain + IPv6 ==\n");
    int fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal (domain)");
    if (fd < 0) return;
    CHECK(greet(fd) == 0, "greeting no-auth ditolak (domain)");
    CHECK(connect_domain(fd, "localhost", (uint16_t)g_echo_port) == 0, "CONNECT localhost gagal");
    CHECK(echo_roundtrip(fd, (uint8_t *)"via-domain", 10) == 0, "gema via domain gagal");
    close(fd);
    if (!g_have_v6) { printf("(IPv6 tidak tersedia di sandbox, lewati CONNECT ::1)\n"); return; }
    fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal (v6)");
    if (fd < 0) return;
    CHECK(greet(fd) == 0, "greeting no-auth ditolak (v6)");
    uint8_t q[22] = { 5, 1, 0, 4 };
    memset(q + 4, 0, 15); q[19] = 1;   /* ::1 */
    q[20] = (uint8_t)(g_echo_port >> 8); q[21] = (uint8_t)(g_echo_port & 0xff);
    CHECK(write_all(fd, q, 22) == 0, "kirim CONNECT ::1 gagal");
    uint8_t r[10];
    CHECK(read_exact(fd, r, 10) == 0 && r[0] == 5 && r[1] == 0, "CONNECT ::1 ditolak (rep %d)", r[1]);
    CHECK(echo_roundtrip(fd, (uint8_t *)"via-v6", 6) == 0, "gema via IPv6 gagal");
    close(fd);
}

static void test_reject(void) {
    printf("== penolakan (metode/VER/CMD/ATYP/tujuan) ==\n");
    int fd;
    uint8_t r[10];
    /* Metode tanpa no-auth -> [5, 0xFF] lalu tutup. */
    fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal (metode)");
    uint8_t g[4] = { 5, 2, 2, 3 };
    CHECK(write_all(fd, g, 4) == 0, "kirim greeting metode 2/3 gagal");
    CHECK(read_exact(fd, r, 2) == 0 && r[0] == 5 && r[1] == 0xFF, "metode tanpa no-auth tidak ditolak 0xFF");
    CHECK(recv(fd, r, 1, 0) <= 0, "koneksi tidak ditutup sesudah 0xFF");
    close(fd);
    /* VER 4 -> ditutup tanpa balasan. */
    fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal (VER)");
    uint8_t g4[3] = { 4, 1, 0 };
    CHECK(write_all(fd, g4, 3) == 0, "kirim greeting VER 4 gagal");
    CHECK(recv(fd, r, 1, 0) <= 0, "VER 4 tidak ditutup");
    close(fd);
    /* CMD BIND (0x02) -> REP 7. */
    fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal (BIND)");
    CHECK(greet(fd) == 0, "greeting gagal (BIND)");
    uint8_t bind[10] = { 5, 2, 0, 1, 127, 0, 0, 1, 0, 80 };
    CHECK(write_all(fd, bind, 10) == 0, "kirim BIND gagal");
    CHECK(read_exact(fd, r, 10) == 0 && r[1] == 7, "BIND tidak ditolak REP 7 (rep %d)", r[1]);
    close(fd);
    /* CMD UDP ASSOCIATE (0x03) -> REP 7 (UDP ASSOCIATE dilarang). */
    fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal (ASSOC)");
    CHECK(greet(fd) == 0, "greeting gagal (ASSOC)");
    uint8_t assoc[10] = { 5, 3, 0, 1, 127, 0, 0, 1, 0, 0 };
    CHECK(write_all(fd, assoc, 10) == 0, "kirim UDP ASSOCIATE gagal");
    CHECK(read_exact(fd, r, 10) == 0 && r[1] == 7, "UDP ASSOCIATE tidak ditolak REP 7 (rep %d)", r[1]);
    close(fd);
    /* ATYP salah (0x02) -> REP 8. */
    fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal (ATYP)");
    CHECK(greet(fd) == 0, "greeting gagal (ATYP)");
    uint8_t badatyp[10] = { 5, 1, 0, 2, 1, 2, 3, 4, 0, 80 };
    CHECK(write_all(fd, badatyp, 10) == 0, "kirim ATYP salah gagal");
    CHECK(read_exact(fd, r, 10) == 0 && r[1] == 8, "ATYP salah tidak ditolak REP 8 (rep %d)", r[1]);
    close(fd);
    /* Tujuan ditolak (127.0.0.1:1) -> REP 5. */
    fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal (refused)");
    CHECK(greet(fd) == 0, "greeting gagal (refused)");
    CHECK(connect_v4(fd, 1) == 5, "tujuan ditolak tidak dibalas REP 5");
    close(fd);
    /* Domain satu label 200 char (> batas label DNS 63) -> resolve
     * gagal tanpa jaringan -> REP 4. */
    fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal (domain panjang)");
    CHECK(greet(fd) == 0, "greeting gagal (domain panjang)");
    char longdom[201];
    memset(longdom, 'a', 200); longdom[200] = 0;
    int rep = connect_domain(fd, longdom, 80);
    CHECK(rep == 4, "domain tak ter-resolve tidak dibalas REP 4 (rep %d)", rep);
    close(fd);
}

static void test_pipeline_fragmented(void) {
    printf("== pipelining + fragmentasi greeting/CONNECT ==\n");
    /* Greeting + CONNECT + payload dalam SATU write, sebelum client
     * membaca balasan greeting. Parser read_exact tidak boleh
     * membuang byte sesudah greeting. */
    int fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal (pipeline)");
    if (fd < 0) return;
    uint8_t all[3 + 10 + 11] = { 5, 1, 0,
        5, 1, 0, 1, 127, 0, 0, 1,
        (uint8_t)(g_echo_port >> 8), (uint8_t)(g_echo_port & 0xff) };
    memcpy(all + 13, "pipeline-ok", 11);
    CHECK(write_all(fd, all, sizeof all) == 0, "kirim pipeline gagal");
    uint8_t r[12];
    CHECK(read_exact(fd, r, 12) == 0 && r[0] == 5 && r[1] == 0 &&
          r[2] == 5 && r[3] == 0, "balasan pipeline salah");
    uint8_t back[11];
    CHECK(read_exact(fd, back, sizeof back) == 0 &&
          memcmp(back, "pipeline-ok", sizeof back) == 0,
          "gema pipeline gagal");
    close(fd);

    /* Kebalikannya: greeting dan CONNECT tiba byte demi byte. */
    fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal (fragmentasi)");
    if (fd < 0) return;
    uint8_t g[3] = { 5, 1, 0 };
    for (size_t i = 0; i < sizeof g; i++) {
        CHECK(write_all(fd, g + i, 1) == 0, "kirim greeting terfragmentasi gagal");
        usleep(1000);
    }
    CHECK(read_exact(fd, r, 2) == 0 && r[0] == 5 && r[1] == 0,
          "balasan greeting terfragmentasi salah");
    uint8_t q[10] = { 5, 1, 0, 1, 127, 0, 0, 1,
        (uint8_t)(g_echo_port >> 8), (uint8_t)(g_echo_port & 0xff) };
    for (size_t i = 0; i < sizeof q; i++) {
        CHECK(write_all(fd, q + i, 1) == 0, "kirim CONNECT terfragmentasi gagal");
        usleep(1000);
    }
    CHECK(read_exact(fd, r, 10) == 0 && r[0] == 5 && r[1] == 0,
          "balasan CONNECT terfragmentasi salah");
    close(fd);
}

static void test_concurrent_greetings(void) {
    printf("== 64 greeting serentak lalu CONNECT ==\n");
    enum { N = 64 };
    int fds[N];
    for (int i = 0; i < N; i++) {
        fds[i] = s5_connect();
        CHECK(fds[i] >= 0, "connect listener gagal (serentak %d)", i);
        if (fds[i] < 0) return;
    }
    uint8_t g[3] = { 5, 1, 0 };
    for (int i = 0; i < N; i++)
        CHECK(write_all(fds[i], g, sizeof g) == 0, "kirim greeting serentak %d gagal", i);
    for (int i = 0; i < N; i++) {
        uint8_t r[2];
        CHECK(read_exact(fds[i], r, sizeof r) == 0 && r[0] == 5 && r[1] == 0,
              "balasan greeting serentak %d salah", i);
    }
    for (int i = 0; i < N; i++)
        CHECK(connect_v4(fds[i], (uint16_t)g_echo_port) == 0,
              "CONNECT serentak %d gagal", i);
    for (int i = 0; i < N; i++) close(fds[i]);
}

static void test_half_close(void) {
    printf("== half-close client ==\n");
    int fd = s5_connect();
    CHECK(fd >= 0, "connect listener gagal (half-close)");
    if (fd < 0) return;
    CHECK(greet(fd) == 0, "greeting gagal (half-close)");
    CHECK(connect_v4(fd, (uint16_t)g_echo_port) == 0, "CONNECT gagal (half-close)");
    CHECK(write_all(fd, (uint8_t *)"ping-half", 9) == 0, "kirim gagal (half-close)");
    shutdown(fd, SHUT_WR);   /* client selesai kirim, tetap baca balasan */
    uint8_t back[16]; size_t got = 0;
    while (got < 9) {
        ssize_t n = recv(fd, back + got, 9 - got, 0);
        if (n <= 0) break;
        got += (size_t)n;
    }
    CHECK(got == 9 && memcmp(back, "ping-half", 9) == 0, "balasan half-close gagal (got %zu)", got);
    /* Sesudah balasan, server menutup (echo melihat EOF) -> client dapat EOF. */
    ssize_t n = recv(fd, back, 1, 0);
    CHECK(n <= 0, "tidak ada EOF sesudah half-close (n=%zd)", n);
    close(fd);
}

static void test_no_udp(void) {
    printf("== UDP murni: tidak ada layanan UDP di port listener ==\n");
    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    struct timeval tv = { 0, 200000 };
    setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t)g_s5_port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    /* Kirim datagram ke port SOCKS5: tidak boleh ada balasan apa pun
     * (modul ini tidak pernah bind UDP; datagram UDP aplikasi lewat
     * jalur datagram murni frame 0x02, bukan lewat listener ini). */
    sendto(ufd, "x", 1, 0, (struct sockaddr *)&a, sizeof a);
    uint8_t buf[16];
    ssize_t n = recvfrom(ufd, buf, sizeof buf, 0, NULL, NULL);
    CHECK(n < 0, "port SOCKS5 membalas UDP (n=%zd) — modul tidak boleh punya soket UDP", n);
    close(ufd);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    pthread_t et;
    if (pthread_create(&et, NULL, echo_main, NULL) != 0) { printf("GAGAL: thread echo\n"); return 1; }
    pthread_detach(et);
    /* Tunggu echo server siap (port terisi). */
    for (int i = 0; i < 100 && g_echo_port == 0; i++) usleep(10000);
    CHECK(g_echo_port != 0, "echo server tidak siap");
    g_s5_port = dnstt_socks5_start("127.0.0.1", 0);
    CHECK(g_s5_port > 0, "listener SOCKS5 gagal start (port %d)", g_s5_port);
    if (g_s5_port <= 0) { printf("GAGAL total: %d\n", fails); return 1; }
    printf("listener SOCKS5 di 127.0.0.1:%d, echo di :%d (v6=%d)\n", g_s5_port, g_echo_port, g_have_v6);
    test_connect_v4();
    test_connect_domain_v6();
    test_pipeline_fragmented();
    test_concurrent_greetings();
    test_reject();
    test_half_close();
    test_no_udp();
    printf(fails == 0 ? "SEMUA TES SOCKS5 LULUS\n" : "TES SOCKS5: %d GAGAL\n", fails);
    return fails == 0 ? 0 : 1;
}
