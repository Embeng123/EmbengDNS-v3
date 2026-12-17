/* IO aplikasi nyata untuk pompa datagram (soket UDP 127.0.0.1:18081 +
 * pipa bangun). Dipindah dari src/main.c tanpa perubahan perilaku,
 * KECUALI perbaikan gantungan wake-pipe (diagnosa #65-LOG2) — lihat
 * komentar di dgram_udp_recv dan dgram_udp_ctx_new. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "dgram_udp_io.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

struct dgram_udp_ctx *dgram_udp_ctx_new(uint16_t port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        fputs(".\n", stderr);
        return NULL;
    }
    int rcvbuf = 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
    /* SO_REUSEADDR: proses baru boleh bind 18081 walau proses lama
     * belum melepas soketnya (teardown lambat / retry cepat) — tanpa
     * ini retry cepat gagal bind dan Cek 1/3 gagal instan. */
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        fputs(".\n", stderr);
        close(fd);
        return NULL;
    }
    struct dgram_udp_ctx *u = malloc(sizeof *u);
    if (!u) { close(fd); return NULL; }
    u->fd = fd;
    u->pollerr_consec = 0;
    u->pollerr_total = 0;
    /* Pipa bangun jemput instan (Aturan 2): KEDUA ujung non-blocking.
     * PERBAIKAN #65-LOG2: dulu hanya ujung tulis yang di-set — kuras
     * `while (read(wake_rd,...) > 0)` menggantung pompa selamanya
     * begitu pipa kosong (read() blocking menunggu byte yang tidak
     * akan datang, pipa tidak pernah EOF). Sekarang ujung baca juga
     * non-blocking, jadi read() kosong langsung kembali -1/EAGAIN. */
    int wpipe[2] = { -1, -1 };
    if (pipe(wpipe) != 0) { free(u); close(fd); return NULL; }
    u->wake_rd = wpipe[0];
    u->wake_wr = wpipe[1];
    int fl = fcntl(u->wake_wr, F_GETFL);
    if (fl >= 0) fcntl(u->wake_wr, F_SETFL, fl | O_NONBLOCK);
    fl = fcntl(u->wake_rd, F_GETFL);
    if (fl >= 0) fcntl(u->wake_rd, F_SETFL, fl | O_NONBLOCK);
    return u;
}

void dgram_udp_ctx_free(struct dgram_udp_ctx *u) {
    if (!u) return;
    if (u->fd >= 0) close(u->fd);
    if (u->wake_rd >= 0) close(u->wake_rd);
    if (u->wake_wr >= 0) close(u->wake_wr);
    free(u);
}

int dgram_udp_recv(void *ctx, uint8_t *buf, size_t cap, size_t *len_out,
                   struct sockaddr_in *sender, int timeout_ms) {
    struct dgram_udp_ctx *u = ctx;
    /* Poll soket UDP + pipa bangun (jemput instan, Aturan 2): recv_main
     * menulis 1 byte ke pipa sesudah respons datagram berisi data,
     * supaya recv yang sedang menunggu 200 ms segera kembali 0 dan
     * pompa memeriksa bendera jemput instan. Datagram yang sudah
     * menunggu didahulukan dari bangun (tidak ada bangun yang hilang:
     * byte yang belum dibuang membuat recv berikut langsung kembali). */
    for (;;) {
        struct pollfd pfds[2] = { { .fd = u->fd, .events = POLLIN, .revents = 0 },
                                  { .fd = u->wake_rd, .events = POLLIN, .revents = 0 } };
        int r = poll(pfds, 2, timeout_ms);
        if (r == 0) { u->pollerr_consec = 0; return 0; }
        if (r < 0) {
            if (errno == EINTR) continue; /* sinyal: coba lagi */
            return -1;
        }
        if (pfds[0].revents & POLLIN) {
            socklen_t sl = sizeof *sender;
            memset(sender, 0, sizeof *sender);
            ssize_t n = recvfrom(u->fd, buf, cap, 0, (struct sockaddr *)sender, &sl);
            if (n < 0) {
                if (errno == EINTR) continue; /* sinyal: coba lagi */
                /* Sementara: tidak ada data / ICMP sesaat — pompa jalan terus. */
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNREFUSED) {
                    u->pollerr_consec = 0;
                    return 0;
                }
                return -1;
            }
            u->pollerr_consec = 0;
            *len_out = (size_t)n;
            return 1;
        }
        if (pfds[0].revents & (POLLERR | POLLHUP)) {
            /* Error soket sesaat (paling sering ICMP port-unreachable
             * dari balasan ke port aplikasi yang sudah tutup): bersihkan
             * error yang menempel di soket, pompa TETAP jalan — satu
             * error tidak boleh membunuh jalur UDP selamanya (diagnosa
             * #63). Mati hanya bila error berulang terus (persisten). */
            int err = 0;
            socklen_t elen = sizeof err;
            getsockopt(u->fd, SOL_SOCKET, SO_ERROR, &err, &elen);
            u->pollerr_total++;
            u->pollerr_consec++;
            if (u->pollerr_total <= 3 || u->pollerr_total % 100 == 0)
                fputs(".\n", stderr);
            if (u->pollerr_consec > 1000000) { /* ~1 detik error terus: persisten */
                errno = err ? err : EIO;
                return -1;
            }
            poll(NULL, 0, 10); /* jeda 10 ms: jangan putar kencang */
            return 0;
        }
        if (pfds[0].revents & POLLNVAL) return -1; /* fd tidak valid: fatal */
        if (pfds[1].revents & POLLIN) {
            /* PERBAIKAN #65-LOG2: kuras SEKALI baca saja (paling banyak
             * 64 byte; bangun hanya butuh 1 byte sebagai sinyal).
             * Kuras lama `while (read(...) > 0)` PERNAH membunuh jalur
             * UDP selamanya: begitu byte terakhir terkuras, read()
             * berikutnya menunggu selamanya (pipa tidak pernah EOF).
             * Sisa byte yang belum dibuang membuat poll() berikut
             * langsung kembali — tidak ada bangun yang hilang. */
            uint8_t tmp[64];
            ssize_t dr = read(u->wake_rd, tmp, sizeof tmp);
            (void)dr; /* -1/EAGAIN = pipa sudah kosong: bukan masalah */
            u->pollerr_consec = 0;
            return 0;
        }
        return 0;
    }
}

void dgram_udp_wake(void *ctx) {
    struct dgram_udp_ctx *u = ctx;
    uint8_t b = 1;
    /* Non-blocking; EAGAIN = sudah ada bangun tertunda di pipa. */
    ssize_t w = write(u->wake_wr, &b, 1);
    (void)w;
}

int dgram_udp_send(void *ctx, const struct sockaddr_in *dst,
                   const uint8_t *buf, size_t len) {
    struct dgram_udp_ctx *u = ctx;
    return sendto(u->fd, buf, len, 0, (const struct sockaddr *)dst, sizeof *dst) == (ssize_t)len ? 0 : -1;
}

/* Nyalakan pompa datagram pada sesi terowongan hidup pertama.
 * Bila jalur datagram tidak siap -> jalan TCP-only (seperti
 * fallback relay dulu). */
void start_dgram_pump(dnstt_session *sess) {
    if (!sess) { fputs(".\n", stderr); return; }
    if (!dnstt_session_dgram_ready(sess)) {
        fputs(".\n", stderr);
        return;
    }
    struct dgram_udp_ctx *u = dgram_udp_ctx_new(DNSTT_UDP_RELAY_PORT);
    if (!u) return; /* pesan gagal sudah dicetak konstruktor */
    dnstt_dgram_app_io io = { u, dgram_udp_recv, dgram_udp_send, NULL, dgram_udp_wake };
    if (dnstt_session_start_dgram_pump(sess, &io) != 0) {
        fputs(".\n", stderr);
        dgram_udp_ctx_free(u);
        return;
    }
    fputs(".\n", stderr);
}
