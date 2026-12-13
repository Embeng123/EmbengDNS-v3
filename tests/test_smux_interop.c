/* Tes interop smux: client C lawan server Go xtaci/smux v1.5.24 (v2)
 * via TCP loopback 127.0.0.1:25556 (program smuxecho: echo per stream). */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "../src/dnstt_smux.h"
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
static int read_full(dnstt_smux_stream *st, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) { long r = dnstt_smux_read(st, buf + got, len - got); if (r <= 0) return -1; got += (size_t)r; }
    return 0;
}
int main(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons(25556);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) { printf("SKIP: server smux Go tidak jalan di :25556\n"); close(fd); return 0; }
    dnstt_io io = { &fd, fd_write, fd_read };
    dnstt_smux_session *sess = dnstt_smux_client_new(&io);
    /* 1) dua stream bersamaan, data tidak boleh tertukar */
    dnstt_smux_stream *s1 = dnstt_smux_open_stream(sess);
    dnstt_smux_stream *s2 = dnstt_smux_open_stream(sess);
    if (!s1 || !s2) { printf("GAGAL open stream\n"); return 1; }
    printf("open 2 stream: OK (sid %u & %u)\n", dnstt_smux_stream_id(s1), dnstt_smux_stream_id(s2));
    const char *m1 = "stream satu: halo dari embengdns";
    const char *m2 = "stream dua: data yang berbeda!!!";
    if (dnstt_smux_write(s1, (const uint8_t *)m1, strlen(m1)) != 0) { printf("GAGAL tulis s1\n"); return 1; }
    if (dnstt_smux_write(s2, (const uint8_t *)m2, strlen(m2)) != 0) { printf("GAGAL tulis s2\n"); return 1; }
    uint8_t buf[128];
    /* baca s2 dulu (urutannya dibalik) untuk membuktikan multiplexing */
    if (read_full(s2, buf, strlen(m2)) != 0 || memcmp(buf, m2, strlen(m2)) != 0) { printf("GAGAL echo s2\n"); return 1; }
    if (read_full(s1, buf, strlen(m1)) != 0 || memcmp(buf, m1, strlen(m1)) != 0) { printf("GAGAL echo s1\n"); return 1; }
    printf("multiplex 2 stream: OK (echo benar, tidak tertukar, dibaca terbalik)\n");
    /* 2) transfer besar 600.000 byte di s1: memaksa flow control UPD
     * (window awal cuma 262144) */
    static uint8_t big[600000], back[600000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 17 + 3);
    if (dnstt_smux_write(s1, big, sizeof big) != 0) { printf("GAGAL tulis besar\n"); return 1; }
    if (read_full(s1, back, sizeof back) != 0 || memcmp(big, back, sizeof big) != 0) { printf("GAGAL echo besar\n"); return 1; }
    printf("transfer 600000 byte: OK (flow control UPD jalan dua arah)\n");
    /* 3) tutup s1 dengan FIN, s2 harus tetap hidup */
    if (dnstt_smux_close_stream(s1) != 0) { printf("GAGAL FIN s1\n"); return 1; }
    if (dnstt_smux_write(s2, (const uint8_t *)m1, strlen(m1)) != 0) { printf("GAGAL tulis s2 setelah FIN s1\n"); return 1; }
    if (read_full(s2, buf, strlen(m1)) != 0 || memcmp(buf, m1, strlen(m1)) != 0) { printf("GAGAL echo s2 setelah FIN s1\n"); return 1; }
    printf("FIN satu stream: OK (stream lain tetap jalan)\n");
    dnstt_smux_close_stream(s2);
    dnstt_smux_session_free(sess);
    close(fd);
    printf("SEMUA TEST SMUX INTEROP LULUS\n");
    return 0;
}
