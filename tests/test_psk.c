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

    /* PSK per paket: proof server palsu tidak boleh membuat state
     * ready (encrypt/dgram_key harus gagal), re-key sah mengganti
     * kunci, reply duplikat diabaikan, dan server_verify menolak
     * hello sampah tanpa alokasi. */
    {
        uint8_t hello[DNSTT_PSK_HELLO_LEN], reply[DNSTT_PSK_HELLO_LEN];
        dnstt_psk_pkt *cst = NULL, *sst = NULL;
        assert(dnstt_psk_pkt_client_hello(PSK, hello, &cst) == 0 && cst);
        assert(dnstt_psk_pkt_server_verify(PSK, hello, sizeof hello) == 0);
        uint8_t junk[DNSTT_PSK_HELLO_LEN] = {0};
        assert(dnstt_psk_pkt_server_verify(PSK, junk, sizeof junk) != 0);
        assert(dnstt_psk_pkt_server_hello(PSK, hello, sizeof hello,
                                          reply, &sst) == 0 && sst);
        uint8_t forged[DNSTT_PSK_HELLO_LEN];
        memcpy(forged, reply, sizeof forged);
        forged[DNSTT_PSK_HELLO_LEN - 1] ^= 0xFF; /* rusak proof */
        assert(dnstt_psk_pkt_client_finish(cst, forged, sizeof forged) != 0);
        uint8_t out[64], dk3[32];
        assert(dnstt_psk_pkt_encrypt(cst, (const uint8_t *)"x", 1,
                                     out, sizeof out) < 0);
        assert(dnstt_psk_pkt_dgram_key(cst, dk3) != 0);
        /* Reply sah sesudah yang palsu: harus diterima. */
        assert(dnstt_psk_pkt_client_finish(cst, reply, sizeof reply) == 0);
        long n = dnstt_psk_pkt_encrypt(cst, (const uint8_t *)"halo", 4,
                                       out, sizeof out);
        assert(n > 0);
        uint8_t plain[64];
        assert(dnstt_psk_pkt_decrypt(sst, out, (size_t)n,
                                     plain, sizeof plain) == 4);
        assert(memcmp(plain, "halo", 4) == 0);
        /* Duplikat reply yang sama: no-op, kunci tetap jalan. */
        assert(dnstt_psk_pkt_client_finish(cst, reply, sizeof reply) == 0);
        n = dnstt_psk_pkt_encrypt(cst, (const uint8_t *)"lagi", 4,
                                  out, sizeof out);
        assert(n > 0);
        assert(dnstt_psk_pkt_decrypt(sst, out, (size_t)n,
                                     plain, sizeof plain) == 4);
        /* Downstream server->client: arah yang gagal di lapangan kode=-3.      * Kunci s2c harus sama dengan proof VERIFY, ctr naik, replay dan      * tamper ditolak. */     for (int i = 0; i < 8; i++) { uint8_t msg[40]; for (int j = 0; j < 40; j++) msg[j] = (uint8_t)(i * 40 + j); n = dnstt_psk_pkt_encrypt(sst, msg, sizeof msg, out, sizeof out); assert(n == 40 + 4 + 16); assert(dnstt_psk_pkt_decrypt(cst, out, (size_t)n, plain, sizeof plain) == 40); assert(memcmp(plain, msg, 40) == 0); assert(dnstt_psk_pkt_decrypt(cst, out, (size_t)n, plain, sizeof plain) == -2); }     n = dnstt_psk_pkt_encrypt(sst, (const uint8_t *)"turun", 5, out, sizeof out); assert(n > 0); out[n - 1] ^= 0xFF; assert(dnstt_psk_pkt_decrypt(cst, out, (size_t)n, plain, sizeof plain) == -1);     dnstt_psk_pkt_free(cst);
        dnstt_psk_pkt_free(sst);
        printf("test_psk pkt re-key/proof OK\n");
    }
    printf("test_psk OK\n");
    return 0;
}
