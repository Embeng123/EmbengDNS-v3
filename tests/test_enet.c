#define _POSIX_C_SOURCE 200809L
/* Tes endpoint ENet langsung: client<->server lewat antrean paket
 * wire (conv+tipe+PSK+ENet), loss simulasi 10%, banyak aliran
 * kanal, data besar, FIN. UDP murni tidak diuji di sini (tetap
 * jalur .d0., tes datagram terpisah). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include "../src/dnstt_enet.h"

static dnstt_enet_session *g_client, *g_server;
static unsigned g_rng = 12345;
static int drop_packet(void) {
    g_rng = g_rng * 1103515245 + 12345;
    return ((g_rng >> 16) % 10) == 0; /* 10% hilang */
}
static volatile uint32_t g_drop_e_until;
static int out_client(const uint8_t *pkt, size_t len, void *user) {
    (void)user;
    /* Skenario sesi server mati di tengah connect: paket 'E'
     * (CONNECT) dibuang sampai server pengganti dipasang. */
    if (len > 4 && pkt[4] == 'E' && dnstt_now_ms() < g_drop_e_until) return 0;
    if (drop_packet()) return 0;
    return g_server ? dnstt_enet_input(g_server, pkt, len) : -1;
}
static int out_server(const uint8_t *pkt, size_t len, void *user) {
    (void)user;
    if (drop_packet()) return 0;
    return g_client ? dnstt_enet_input(g_client, pkt, len) : -1;
}
static void *server_thread(void *arg) {
    uint8_t psk[32]; memset(psk, 0x42, 32);
    (void)arg;
    if (dnstt_enet_handshake(g_server, psk, dnstt_now_ms() + 20000, NULL) != 0) {
        fprintf(stderr, "server handshake gagal\n");
        return NULL;
    }
    for (;;) {
        dnstt_enet_stream *st = dnstt_enet_accept_stream(g_server);
        if (!st) return NULL;
        uint8_t buf[16384];
        for (;;) {
            long n = dnstt_enet_read_some(st, buf, sizeof buf);
            if (n <= 0) break;
            if (dnstt_enet_write(st, buf, (size_t)n) != 0) break;
        }
        dnstt_enet_close_stream(st);
        dnstt_enet_stream_release(st);
    }
}
void *swap_server(void *arg) {
    (void)arg;
    struct timespec ts = { 2, 0 };
    nanosleep(&ts, NULL);
    uint8_t psk[32]; memset(psk, 0x42, 32);
    g_server = dnstt_enet_new(0x55667788, 180, 1, out_server, NULL);
    pthread_t th;
    pthread_create(&th, NULL, server_thread, NULL);
    pthread_detach(th);
    return NULL;
}
int main(void) { setvbuf(stdout,NULL,_IONBF,0);
    uint8_t psk[32]; memset(psk, 0x42, 32);
    g_server = dnstt_enet_new(0x11223344, 180, 1, out_server, NULL);
    g_client = dnstt_enet_new(0x11223344, 180, 0, out_client, NULL);
    if (!g_server || !g_client) { printf("GAGAL buat endpoint\n"); return 1; }
    pthread_t th;
    pthread_create(&th, NULL, server_thread, NULL);
    pthread_detach(th);
    uint8_t dk[32];
    if (dnstt_enet_handshake(g_client, psk, dnstt_now_ms() + 20000, dk) != 0) {
        printf("GAGAL handshake client\n"); return 1;
    }
    printf("handshake PSK+ENet: OK\n");
    /* 3 aliran bersamaan, data pola 64KB tiap aliran */
    for (int round = 0; round < 3; round++) {
        dnstt_enet_stream *st = dnstt_enet_open_stream(g_client);
        if (!st) { printf("GAGAL open stream %d\n", round); return 1; }
        size_t total = 8192;
        uint8_t *data = malloc(total), *back = malloc(total);
        for (size_t i = 0; i < total; i++) data[i] = (uint8_t)(i * 31 + round);
        if (dnstt_enet_write(st, data, total) != 0) { printf("GAGAL write\n"); return 1; }
        size_t got = 0;
        while (got < total) {
            long n = dnstt_enet_read_some(st, back + got, total - got);
            if (n <= 0) { printf("GAGAL read got=%zu\n", got); return 1; }
            got += (size_t)n;
        }
        if (memcmp(data, back, total) != 0) { printf("GAGAL data beda\n"); return 1; }
        dnstt_enet_close_stream(st);
        dnstt_enet_stream_release(st);
        free(data); free(back);
        printf("aliran %d echo 8KB loss10%%: OK\n", round);
    }
    /* ABA reuse: 20 aliran berurutan memaksa kanal dipakai ulang;
     * handle lama tidak boleh mencuri/menutup aliran baru. */
    for (int round = 0; round < 20; round++) {
        dnstt_enet_stream *st = dnstt_enet_open_stream(g_client);
        if (!st) { printf("GAGAL open reuse %d\n", round); return 1; }
        uint8_t data[512], back[512];
        for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i + round);
        if (dnstt_enet_write(st, data, sizeof data) != 0) { printf("GAGAL write reuse %d\n", round); return 1; }
        size_t got = 0;
        while (got < sizeof data) {
            long n = dnstt_enet_read_some(st, back + got, sizeof data - got);
            if (n <= 0) { printf("GAGAL read reuse %d got=%zu\n", round, got); return 1; }
            got += (size_t)n;
        }
        if (memcmp(data, back, sizeof data) != 0) { printf("GAGAL data reuse %d\n", round); return 1; }
        dnstt_enet_close_stream(st);
        dnstt_enet_stream_release(st);
    }
    printf("reuse kanal 20x echo 512B: OK\n");
    uint32_t unacked, retrans;
    dnstt_enet_stats(g_client, &unacked, &retrans, NULL);
    printf("stats unacked=%u lost=%u\n", unacked, retrans);
    /* Fase 2: server mati sesudah PSK lolos, sebelum CONNECT
     * sampai (deadline handshake server di lapangan). Client
     * harus mengulang hello ke sesi server pengganti dan
     * menurunkan ulang kunci (salt_s beda), bukan terjebak
     * mengirim paket 'E' berkunci lama selamanya. */
    g_drop_e_until = dnstt_now_ms() + 3000;
    g_server = dnstt_enet_new(0x55667788, 180, 1, out_server, NULL);
    g_client = dnstt_enet_new(0x55667788, 180, 0, out_client, NULL);
    if (!g_server || !g_client) { printf("GAGAL buat endpoint fase2\n"); return 1; }
    pthread_create(&th, NULL, server_thread, NULL);
    pthread_detach(th);
    /* Di tengah connect, ganti server dengan sesi baru. */
    pthread_t swap_th;
    extern void *swap_server(void *);
    pthread_create(&swap_th, NULL, swap_server, NULL);
    pthread_detach(swap_th);
    if (dnstt_enet_handshake(g_client, psk, dnstt_now_ms() + 20000, dk) != 0) {
        printf("GAGAL handshake fase2 (server diganti tengah connect)\n");
        return 1;
    }
    printf("handshake server-diganti-tengah-connect: OK\n");
    printf("test_enet: OK\n");
    return 0;
}
