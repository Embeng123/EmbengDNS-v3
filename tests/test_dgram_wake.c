/* Tes regresi gantungan wake-pipe (diagnosa #65-LOG2): dgram_udp_recv
 * YANG SEBENARNYA (src/dgram_udp_io.c) dengan pipa nyata + soket nyata.
 *
 * Urutan lapangan yang direproduksi: datagram tiba -> jawaban datang
 * -> wake() dipanggil -> datagram BERIKUTNYA tetap dibaca pompa.
 * Pada kode lama, wake pertama menggantung recv selamanya di
 * `while (read(wake_rd,...) > 0)` (read() blocking pada pipa kosong),
 * sehingga thread penerima tidak pernah kembali — tes ini GAGAL
 * (timeout). Pada kode baru, recv kembali segera dan datagram
 * berikut dibaca — tes ini LULUS.
 *
 * Karena sandbox memblokir UDP (termasuk loopback), fd UDP ctx diganti
 * dengan ujung socketpair SOCK_DGRAM (semantik datagram sama; yang
 * diuji adalah pipa bangun + poll/recv, bukan jaringan). */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <time.h>
#include "../src/dgram_udp_io.h"
#include "../src/dnstt_udp_relay.h"

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("GAGAL: " __VA_ARGS__); printf("\n"); fails++; } \
} while (0)

static void msleep(long ms) {
    struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}
static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
/* Tunggu hingga *p >= target atau batas ms habis. 1 = tercapai. */
static int wait_until(volatile int *p, int target, long deadline_ms) {
    uint64_t t0 = now_ms();
    while ((int)*p < target) {
        if ((int64_t)(now_ms() - t0) >= deadline_ms) return 0;
        msleep(10);
    }
    return 1;
}

static volatile int g_returns = 0;   /* recv kembali 0 (timeout / bangun) */
static volatile int g_datagrams = 0; /* recv kembali 1 (datagram dibaca) */
static volatile int g_errors = 0;    /* recv kembali -1 (fatal) */
static volatile size_t g_last_len = 0;
static volatile int g_stop = 0;

static void *recv_thread_main(void *arg) {
    struct dgram_udp_ctx *u = arg;
    uint8_t buf[65536];
    while (!g_stop) {
        size_t len = 0;
        struct sockaddr_in sender;
        memset(&sender, 0, sizeof sender);
        int r = dgram_udp_recv(u, buf, sizeof buf, &len, &sender, 200);
        if (r == 1) { g_datagrams++; g_last_len = len; }
        else if (r == 0) { g_returns++; }
        else { g_errors++; break; }
    }
    return NULL;
}

int main(void) {
    alarm(30);
    printf("== test_dgram_wake: recv nyata + pipa bangun nyata ==\n");
    struct dgram_udp_ctx *u = dgram_udp_ctx_new(18099);
    CHECK(u != NULL, "dgram_udp_ctx_new gagal");
    if (!u) { printf("GAGAL: ctx NULL\n"); return 1; }
    /* Sandbox memblokir UDP: ganti fd UDP dengan socketpair SOCK_DGRAM
     * (datagram tetap utuh per write; yang diuji pipa + poll/recv). */
    int sv[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0, "socketpair gagal");
    if (sv[0] < 0) return 1;
    close(u->fd);
    u->fd = sv[0];
    pthread_t th;
    CHECK(pthread_create(&th, NULL, recv_thread_main, u) == 0, "pthread_create gagal");
    if (fails) return 1;
    /* Pastikan loop penerima sudah jalan (satu putaran timeout dulu). */
    CHECK(wait_until(&g_returns, 1, 2000), "penerima tidak jalan (tidak ada timeout pertama)");
    /* 5 putaran: datagram -> wake -> datagram berikut tetap dibaca. */
    for (int round = 0; round < 5; round++) {
        char payload[32];
        int plen = snprintf(payload, sizeof payload, "wake-test-%d", round);
        CHECK(plen > 0, "snprintf gagal");
        int dg0 = g_datagrams;
        ssize_t w = write(sv[1], payload, (size_t)plen);
        CHECK(w == plen, "write datagram putaran %d gagal (%zd)", round, w);
        CHECK(wait_until(&g_datagrams, dg0 + 1, 2000),
              "datagram putaran %d tidak dibaca penerima", round);
        CHECK(g_last_len == (size_t)plen, "panjang datagram putaran %d salah (%zu != %d)",
              round, g_last_len, plen);
        /* Wake: recv harus kembali SEGERA (bukan menggantung di kuras
         * pipa). Pada kode lama, inilah titik gantungnya. */
        int ret0 = g_returns;
        dgram_udp_wake(u);
        CHECK(wait_until(&g_returns, ret0 + 1, 2000),
              "recv TIDAK kembali sesudah wake putaran %d (pompa gantung?)", round);
    }
    CHECK(g_errors == 0, "recv fatal %d kali", g_errors);
    g_stop = 1;
    dgram_udp_wake(u); /* bangunkan recv terakhir supaya cepat keluar */
    msleep(300);
    if (fails == 0) printf("LULUS: 5 putaran datagram->wake->datagram, recv selalu kembali\n");
    else printf("GAGAL: %d cek gagal (lihat di atas)\n", fails);
    fflush(stdout); /* _exit di bawah tidak mem-flush stdio */
    _exit(fails ? 1 : 0);
}
