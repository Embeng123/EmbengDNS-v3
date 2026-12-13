/* Tes interop Noise: client C (embengdns) lawan server Go DNSTT ori
 * (noise.NewServer, flynn/noise) via TCP loopback 127.0.0.1:25555.
 * Server Go-nya: /tmp/dnstt-src/noiseecho (echo setelah handshake). */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "../src/dnstt_noise.h"
static int fd_write(void *ctx, const uint8_t *b, size_t n) {
    int fd = *(int *)ctx; size_t off = 0;
    while (off < n) { ssize_t w = write(fd, b + off, n - off); if (w <= 0) return -1; off += (size_t)w; }
    return 0;
}
static int fd_read(void *ctx, uint8_t *b, size_t n) {
    int fd = *(int *)ctx; size_t off = 0;
    while (off < n) { ssize_t r = read(fd, b + off, n - off); if (r <= 0) return -1; off += (size_t)r; }
    return 0;
}
static int hexval(char c) { return c <= '9' ? c - '0' : c <= 'f' ? c - 'a' + 10 : c - 'A' + 10; }
static void unhex(const char *s, uint8_t *out, size_t n) { for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(hexval(s[2*i]) * 16 + hexval(s[2*i+1])); }
static int connect_server(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons(25555);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) { close(fd); return -1; }
    return fd;
}
int main(void) {
    /* privkey tes yang sama dengan server Go */
    uint8_t priv[32], pub[32], pub_expect[32];
    unhex("9d3f0b6e2a54c187d2e6b0a1f4c85d3e69708a1b2c3d4e5f60718293a4b5c6d7", priv, 32);
    /* pubkey benar diambil dari file server.pub lewat argumen env sederhana:
       di sini kita turunkan dari privkey file server yang dibaca Makefile/test runner.
       Untuk test ini pubkey diturunkan dari privkey server asli via file. */
    FILE *f = fopen("/tmp/testkeys/server.key", "r");
    if (!f) { printf("SKIP: /tmp/testkeys/server.key tidak ada\n"); return 0; }
    char keyhex[65] = {0}; if (fread(keyhex, 1, 64, f) != 64) { fclose(f); printf("SKIP key\n"); return 0; } fclose(f);
    uint8_t spriv[32]; unhex(keyhex, spriv, 32);
    if (dnstt_noise_pubkey_from_privkey(spriv, pub) != 0) { printf("GAGAL turunkan pubkey\n"); return 1; }
    f = fopen("/tmp/testkeys/server.pub", "r");
    char pubhex[65] = {0}; if (f && fread(pubhex, 1, 64, f) == 64) { unhex(pubhex, pub_expect, 32); fclose(f);
        if (memcmp(pub, pub_expect, 32) != 0) { printf("GAGAL: pubkey turunan C != server.pub Go\n"); return 1; }
        printf("pubkey: OK (turunan C dari privkey == server.pub)\n");
    }
    /* 1) handshake + echo pendek */
    int fd = connect_server();
    if (fd < 0) { printf("SKIP: server Go tidak jalan di :25555\n"); return 0; }
    dnstt_io io = { &fd, fd_write, fd_read };
    dnstt_noise *n = dnstt_noise_client_new(&io, pub);
    if (!n) { printf("GAGAL handshake lawan Go\n"); return 1; }
    printf("handshake: OK (C client <-> Go DNSTT server)\n");
    const char *msg = "halo embengdns - tes noise C lawan Go";
    if (dnstt_noise_write(n, (const uint8_t *)msg, strlen(msg)) != 0) { printf("GAGAL tulis\n"); return 1; }
    uint8_t buf[128];
    if (dnstt_noise_read(n, buf, strlen(msg)) != 0 || memcmp(buf, msg, strlen(msg)) != 0) { printf("GAGAL echo pendek\n"); return 1; }
    printf("echo pendek: OK (%zu byte)\n", strlen(msg));
    /* 2) echo besar 10000 byte (uji potongan 4096) */
    static uint8_t big[10000], bigback[10000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 31 + 7);
    if (dnstt_noise_write(n, big, sizeof big) != 0) { printf("GAGAL tulis besar\n"); return 1; }
    if (dnstt_noise_read(n, bigback, sizeof bigback) != 0 || memcmp(big, bigback, sizeof big) != 0) { printf("GAGAL echo besar\n"); return 1; }
    printf("echo 10000 byte: OK (potongan 4096 jalan)\n");
    dnstt_noise_free(n); close(fd);
    /* 3) pubkey salah harus DITOLAK */
    fd = connect_server();
    if (fd >= 0) {
        uint8_t wrongpub[32]; memcpy(wrongpub, pub, 32); wrongpub[0] ^= 0xff;
        dnstt_io io2 = { &fd, fd_write, fd_read };
        dnstt_noise *bad = dnstt_noise_client_new(&io2, wrongpub);
        if (bad) { printf("GAGAL: pubkey salah diterima!\n"); dnstt_noise_free(bad); close(fd); return 1; }
        close(fd);
        printf("pubkey salah: OK (handshake ditolak)\n");
    }
    printf("SEMUA TEST NOISE INTEROP LULUS\n");
    return 0;
}
