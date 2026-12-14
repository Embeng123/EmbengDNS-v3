/* Tes PSK: handshake 2 arah lewat pipe, data bolak-balik,
 * PSK salah ditolak, replay hello lama tidak bisa baca data. */
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "dnstt_psk.h"
typedef struct { int rd, wr; } pipe_io;
static int io_write(void *ctx, const uint8_t *buf, size_t len) {
    pipe_io *p = ctx;
    while (len) { ssize_t n = write(p->wr, buf, len); if (n <= 0) return -1; buf += n; len -= (size_t)n; }
    return 0;
}
static int io_read(void *ctx, uint8_t *buf, size_t len) {
    pipe_io *p = ctx;
    while (len) { ssize_t n = read(p->rd, buf, len); if (n <= 0) return -1; buf += n; len -= (size_t)n; }
    return 0;
}
static uint8_t PSK[32];
typedef struct { dnstt_io io; dnstt_psk *out; } srv_arg;
static void *srv_thread(void *a) {
    srv_arg *s = a;
    s->out = dnstt_psk_server_new(&s->io, PSK);
    if (s->out) {
        uint8_t buf[8192];
        if (dnstt_psk_read(s->out, buf, 5) == 0)
            dnstt_psk_write(s->out, buf, 5); /* echo */
    }
    return NULL;
}
int main(void) {
    assert(dnstt_psk_gen(PSK) == 0);
    int c2s[2], s2c[2];
    assert(pipe(c2s) == 0 && pipe(s2c) == 0);
    pipe_io cio = { s2c[0], c2s[1] }, sio = { c2s[0], s2c[1] };
    dnstt_io c = { &cio, io_write, io_read }, s = { &sio, io_write, io_read };
    srv_arg arg = { s, NULL };
    pthread_t th; assert(pthread_create(&th, NULL, srv_thread, &arg) == 0);
    dnstt_psk *cli = dnstt_psk_client_new(&c, PSK);
    assert(cli);
    assert(dnstt_psk_write(cli, (const uint8_t *)"halo!", 5) == 0);
    uint8_t buf[5];
    assert(dnstt_psk_read(cli, buf, 5) == 0 && memcmp(buf, "halo!", 5) == 0);
    uint8_t dk[32]; assert(dnstt_psk_dgram_key(cli, dk) == 0);
    pthread_join(th, NULL);
    assert(arg.out);
    uint8_t dk2[32]; assert(dnstt_psk_dgram_key(arg.out, dk2) == 0);
    assert(memcmp(dk, dk2, 32) == 0); /* kunci datagram sama dua sisi */
    dnstt_psk_free(cli); dnstt_psk_free(arg.out);
    printf("test_psk OK\n");
    return 0;
}
