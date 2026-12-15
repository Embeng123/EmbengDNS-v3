#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "dnstt_udp_relay.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <poll.h>
#include <sys/socket.h>
#include <arpa/inet.h>

const uint8_t dnstt_udp_relay_magic[DNSTT_UDP_RELAY_MAGIC_LEN] = { 'E', 'M', 'B', 'U', 0x01 };

int dnstt_udp_relay_magic_is(const uint8_t *buf, size_t len) {
    if (len != DNSTT_UDP_RELAY_MAGIC_LEN) return 0;
    return memcmp(buf, dnstt_udp_relay_magic, DNSTT_UDP_RELAY_MAGIC_LEN) == 0;
}

/* ---------- kebijakan egress UDP (tahap 2 semua-UDP) ---------- */
int dnstt_udp_dst_blocked(const uint8_t ip[4], uint16_t port) {
    if (!ip || port == 0) return 1;
    uint8_t a = ip[0], b = ip[1], c = ip[2];
    if (a == 0 || a == 10 || a == 127) return 1;              /* 0/8, privat, loopback */
    if (a == 100 && (b & 0xC0) == 64) return 1;               /* 100.64/10 CGNAT */
    if (a == 169 && b == 254) return 1;                       /* link-local */
    if (a == 172 && (b & 0xF0) == 16) return 1;               /* 172.16/12 privat */
    if (a == 192 && b == 0 && (c == 0 || c == 2)) return 1;   /* 192.0.0/24, TEST-NET-1 */
    if (a == 192 && b == 88 && c == 99) return 1;             /* 6to4 relay lama */
    if (a == 192 && b == 168) return 1;                       /* privat */
    if (a == 198 && (b & 0xFE) == 18) return 1;               /* 198.18/15 benchmarking */
    if (a == 198 && b == 51 && c == 100) return 1;            /* TEST-NET-2 */
    if (a == 203 && b == 0 && c == 113) return 1;              /* TEST-NET-3 */
    if (a >= 224) return 1;                                   /* multicast + reserved + broadcast */
    return 0;
}
void dnstt_udp_rate_init(dnstt_udp_rate *r, uint32_t pkt_rate,
                         uint32_t pkt_burst, uint32_t byte_rate,
                         uint32_t byte_burst) {
    memset(r, 0, sizeof *r);
    pthread_mutex_init(&r->mu, NULL);
    r->pkt_rate = pkt_rate; r->pkt_burst = pkt_burst;
    r->byte_rate = byte_rate; r->byte_burst = byte_burst;
    r->pkt_milli = (int64_t)pkt_burst * 1000;
    r->byte_milli = (int64_t)byte_burst * 1000;
}
void dnstt_udp_rate_destroy(dnstt_udp_rate *r) {
    if (r) pthread_mutex_destroy(&r->mu);
}
int dnstt_udp_rate_allow(dnstt_udp_rate *r, size_t bytes, uint32_t now_ms) {
    if (!r) return 1;
    pthread_mutex_lock(&r->mu);
    if (!r->started) {
        r->started = 1;
        r->last_ms = now_ms;
    } else {
        int32_t elapsed = (int32_t)(now_ms - r->last_ms);
        if (elapsed > 0) {
            r->last_ms = now_ms;
            /* token/dtk = milli-token/ms; byte/dtk = milli-byte/ms */
            r->pkt_milli += (int64_t)elapsed * (int64_t)r->pkt_rate;
            int64_t pcap = (int64_t)r->pkt_burst * 1000;
            if (r->pkt_milli > pcap) r->pkt_milli = pcap;
            if (r->byte_rate) {
                r->byte_milli += (int64_t)elapsed * (int64_t)r->byte_rate;
                int64_t bcap = (int64_t)r->byte_burst * 1000;
                if (r->byte_milli > bcap) r->byte_milli = bcap;
            }
        }
    }
    int64_t byte_cost = r->byte_rate ? (int64_t)bytes * 1000 : 0;
    int ok = r->pkt_milli >= 1000 && r->byte_milli >= byte_cost;
    if (ok) {
        r->pkt_milli -= 1000;
        r->byte_milli -= byte_cost;
    } else {
        r->rate_dropped++;
    }
    pthread_mutex_unlock(&r->mu);
    return ok;
}
void dnstt_udp_rate_blocked_inc(dnstt_udp_rate *r) {
    if (!r) return;
    pthread_mutex_lock(&r->mu);
    r->blocked++;
    pthread_mutex_unlock(&r->mu);
}
void dnstt_udp_rate_stats(dnstt_udp_rate *r, uint64_t *blocked_out,
                          uint64_t *rate_dropped_out) {
    uint64_t b = 0, d = 0;
    if (r) {
        pthread_mutex_lock(&r->mu);
        b = r->blocked; d = r->rate_dropped;
        pthread_mutex_unlock(&r->mu);
    }
    if (blocked_out) *blocked_out = b;
    if (rate_dropped_out) *rate_dropped_out = d;
}

/* ---------- datagram aplikasi ---------- */
int dnstt_udp_app_parse(const uint8_t *dgram, size_t len,
                        uint8_t ip[4], uint16_t *port,
                        const uint8_t **payload, size_t *payload_len) {
    if (len < 6) return -1;
    memcpy(ip, dgram, 4);
    *port = (uint16_t)((dgram[4] << 8) | dgram[5]);
    *payload = dgram + 6;
    *payload_len = len - 6;
    return 0;
}

long dnstt_udp_app_build(const uint8_t ip[4], uint16_t port,
                         const uint8_t *payload, size_t payload_len,
                         uint8_t *out, size_t cap) {
    if (payload_len > DNSTT_UDP_RELAY_MAX_PAYLOAD) return -1;
    if (cap < 6 + payload_len) return -1;
    memcpy(out, ip, 4);
    out[4] = (uint8_t)(port >> 8);
    out[5] = (uint8_t)port;
    if (payload_len) memcpy(out + 6, payload, payload_len);
    return (long)(6 + payload_len);
}

/* ---------- frame stream ---------- */
long dnstt_udp_frame_encode(const uint8_t ip[4], uint16_t port,
                            const uint8_t *payload, size_t payload_len,
                            uint8_t *out, size_t cap) {
    if (payload_len > DNSTT_UDP_RELAY_MAX_PAYLOAD) return -1;
    if (cap < 8 + payload_len) return -1;
    memcpy(out, ip, 4);
    out[4] = (uint8_t)(port >> 8);
    out[5] = (uint8_t)port;
    out[6] = (uint8_t)(payload_len >> 8);
    out[7] = (uint8_t)payload_len;
    if (payload_len) memcpy(out + 8, payload, payload_len);
    return (long)(8 + payload_len);
}

int dnstt_udp_frame_decode_hdr(const uint8_t hdr[8],
                               uint8_t ip[4], uint16_t *port,
                               uint16_t *payload_len) {
    memcpy(ip, hdr, 4);
    *port = (uint16_t)((hdr[4] << 8) | hdr[5]);
    *payload_len = (uint16_t)((hdr[6] << 8) | hdr[7]);
    if (*payload_len > DNSTT_UDP_RELAY_MAX_PAYLOAD) return -1;
    return 0;
}

/* ---------- peta pengirim ---------- */
void dnstt_udp_peer_map_init(dnstt_udp_peer_map *m) {
    memset(m, 0, sizeof *m);
}

void dnstt_udp_peer_map_put(dnstt_udp_peer_map *m,
                            const uint8_t ip[4], uint16_t port,
                            const struct sockaddr_in *sender) {
    for (int i = 0; i < DNSTT_UDP_PEER_MAP_SIZE; i++)
        if (m->e[i].used && memcmp(m->e[i].ip, ip, 4) == 0 && m->e[i].port == port) {
            m->e[i].sender = *sender;
            return;
        }
    for (int i = 0; i < DNSTT_UDP_PEER_MAP_SIZE; i++)
        if (!m->e[i].used) {
            memcpy(m->e[i].ip, ip, 4);
            m->e[i].port = port;
            m->e[i].sender = *sender;
            m->e[i].used = 1;
            return;
        }
    /* Penuh: timpa korban round-robin (tujuan paling lama tak
     * diperbarui; pemakai normal — satu resolver DNS — takkan
     * sampai ke sini). */
    int v = m->next_victim % DNSTT_UDP_PEER_MAP_SIZE;
    m->next_victim++;
    memcpy(m->e[v].ip, ip, 4);
    m->e[v].port = port;
    m->e[v].sender = *sender;
    m->e[v].used = 1;
}

int dnstt_udp_peer_map_get(dnstt_udp_peer_map *m,
                           const uint8_t ip[4], uint16_t port,
                           struct sockaddr_in *sender) {
    for (int i = 0; i < DNSTT_UDP_PEER_MAP_SIZE; i++)
        if (m->e[i].used && memcmp(m->e[i].ip, ip, 4) == 0 && m->e[i].port == port) {
            *sender = m->e[i].sender;
            return 0;
        }
    return -1;
}

/* ---------- transport soket UDP beneran (server) ---------- */
typedef struct {
    int fd;
    volatile int closed;
} sock_ctx;

static int sock_send(void *ctx, const uint8_t ip[4], uint16_t port,
                     const uint8_t *payload, size_t len) {
    sock_ctx *c = ctx;
    if (c->closed) return -1;
    /* Lapis terakhir egress server: pemanggil (datagram/relay)
     * sudah memblokir + menghitung; di sini cukup tolak supaya
     * jalur baru yang lupa memeriksa tetap tidak bisa keluar. */
    if (dnstt_udp_dst_blocked(ip, port)) return -1;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    memcpy(&dst.sin_addr, ip, 4);
    dst.sin_port = htons(port);
    ssize_t n = sendto(c->fd, payload, len, 0,
                       (struct sockaddr *)&dst, sizeof dst);
    return n == (ssize_t)len ? 0 : -1;
}

static int sock_recv(void *ctx, uint8_t ip[4], uint16_t *port,
                     uint8_t *payload, size_t cap, size_t *out_len,
                     int timeout_ms) {
    sock_ctx *c = ctx;
    /* recvfrom penuh (64 KB) dulu, baru putuskan: balasan yang
     * payload-nya > cap DIBUANG utuh (jangan potong — payload
     * terpotong = datagram rusak, bukan datagram hilang). */
    static __thread uint8_t buf[65536];
    struct timespec dl;
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_sec += timeout_ms / 1000;
    dl.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }
    for (;;) {
        if (c->closed) return -1;
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long remain = (long)(dl.tv_sec - now.tv_sec) * 1000
                    + (long)(dl.tv_nsec - now.tv_nsec) / 1000000L;
        if (remain <= 0) return 0;
        struct pollfd pfd = { .fd = c->fd, .events = POLLIN, .revents = 0 };
        int r = poll(&pfd, 1, (int)remain > 1000 ? 1000 : (int)remain);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        if (r == 0) continue;   /* poll habis: cek closed / deadline */
        if (!(pfd.revents & (POLLIN | POLLERR | POLLHUP))) continue;
        struct sockaddr_in src;
        socklen_t slen = sizeof src;
        ssize_t n = recvfrom(c->fd, buf, sizeof buf, 0,
                             (struct sockaddr *)&src, &slen);
        if (n < 0) { if (errno == EINTR || errno == EAGAIN) continue; return -1; }
        /* n == 0 = datagram UDP kosong beneran (bukan EOF seperti TCP):
         * tetap diteruskan sebagai payload kosong (out_len 0). */
        if (src.sin_family != AF_INET) continue;
        if ((size_t)n > cap) continue;   /* kebesaran: buang, tunggu berikut */
        memcpy(ip, &src.sin_addr, 4);
        *port = ntohs(src.sin_port);
        memcpy(payload, buf, (size_t)n);
        *out_len = (size_t)n;
        return 1;
    }
}

static void sock_close(void *ctx) {
    sock_ctx *c = ctx;
    c->closed = 1;
    /* Bangunkan recvfrom yang mungkin terblokir; loop poll juga
     * memeriksa flag closed tiap <=1 detik, jadi ini cuma percepat. */
    shutdown(c->fd, SHUT_RDWR);
}

static void sock_destroy(void *ctx) {
    sock_ctx *c = ctx;
    if (c->fd >= 0) close(c->fd);
    free(c);
}

dnstt_udp_transport *dnstt_udp_socket_transport_new(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return NULL;
    /* Buffer terima besar supaya balasan beruntun tidak kebuang. */
    int rcvbuf = 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
    sock_ctx *c = calloc(1, sizeof *c);
    if (!c) { close(fd); return NULL; }
    c->fd = fd;
    dnstt_udp_transport *tp = calloc(1, sizeof *tp);
    if (!tp) { close(fd); free(c); return NULL; }
    tp->ctx = c;
    tp->send = sock_send;
    tp->recv = sock_recv;
    tp->close = sock_close;
    tp->destroy = sock_destroy;
    return tp;
}

/* ---------- transport soket aplikasi (client/engine) ---------- */
typedef struct {
    int fd;
    volatile int closed;
    pthread_mutex_t mu;   /* melindungi map (send & recv beda thread) */
    dnstt_udp_peer_map map;
} app_ctx;

static int app_send(void *ctx, const uint8_t ip[4], uint16_t port,
                    const uint8_t *payload, size_t len) {
    app_ctx *c = ctx;
    if (c->closed) return -1;
    struct sockaddr_in sender;
    pthread_mutex_lock(&c->mu);
    int rc = dnstt_udp_peer_map_get(&c->map, ip, port, &sender);
    pthread_mutex_unlock(&c->mu);
    if (rc != 0) return -1;   /* balasan tak diminta: buang */
    /* Datagram balasan: [IP sumber][port sumber][payload]. */
    static __thread uint8_t buf[6 + DNSTT_UDP_RELAY_MAX_PAYLOAD];
    long n = dnstt_udp_app_build(ip, port, payload, len, buf, sizeof buf);
    if (n < 0) return -1;
    ssize_t w = sendto(c->fd, buf, (size_t)n, 0,
                       (struct sockaddr *)&sender, sizeof sender);
    return w == n ? 0 : -1;
}

static int app_recv(void *ctx, uint8_t ip[4], uint16_t *port,
                    uint8_t *payload, size_t cap, size_t *out_len,
                    int timeout_ms) {
    app_ctx *c = ctx;
    /* Terima datagram aplikasi penuh dulu (maks 65513 byte), baru
     * parse: payload > cap atau datagram < 6 byte DIBUANG utuh. */
    static __thread uint8_t buf[65536];
    struct timespec dl;
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_sec += timeout_ms / 1000;
    dl.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }
    for (;;) {
        if (c->closed) return -1;
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long remain = (long)(dl.tv_sec - now.tv_sec) * 1000
                    + (long)(dl.tv_nsec - now.tv_nsec) / 1000000L;
        if (remain <= 0) return 0;
        struct pollfd pfd = { .fd = c->fd, .events = POLLIN, .revents = 0 };
        int r = poll(&pfd, 1, (int)remain > 1000 ? 1000 : (int)remain);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        if (r == 0) continue;
        if (!(pfd.revents & (POLLIN | POLLERR | POLLHUP))) continue;
        struct sockaddr_in src;
        socklen_t slen = sizeof src;
        ssize_t n = recvfrom(c->fd, buf, sizeof buf, 0,
                             (struct sockaddr *)&src, &slen);
        if (n < 0) { if (errno == EINTR || errno == EAGAIN) continue; return -1; }
        if (src.sin_family != AF_INET) continue;
        uint8_t dip[4]; uint16_t dport;
        const uint8_t *pl; size_t plen;
        if (dnstt_udp_app_parse(buf, (size_t)n, dip, &dport, &pl, &plen) != 0) continue;
        if (plen > cap) continue;   /* kebesaran: buang, tunggu berikut */
        pthread_mutex_lock(&c->mu);
        dnstt_udp_peer_map_put(&c->map, dip, dport, &src);
        pthread_mutex_unlock(&c->mu);
        memcpy(ip, dip, 4);
        *port = dport;
        if (plen) memcpy(payload, pl, plen);
        *out_len = plen;
        return 1;
    }
}

static void app_close(void *ctx) {
    app_ctx *c = ctx;
    c->closed = 1;
    shutdown(c->fd, SHUT_RDWR);
}

static void app_destroy(void *ctx) {
    app_ctx *c = ctx;
    if (c->fd >= 0) close(c->fd);
    pthread_mutex_destroy(&c->mu);
    free(c);
}

dnstt_udp_transport *dnstt_udp_app_transport_new(int udp_fd) {
    app_ctx *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->fd = udp_fd;
    pthread_mutex_init(&c->mu, NULL);
    dnstt_udp_peer_map_init(&c->map);
    dnstt_udp_transport *tp = calloc(1, sizeof *tp);
    if (!tp) { pthread_mutex_destroy(&c->mu); free(c); return NULL; }
    tp->ctx = c;
    tp->send = app_send;
    tp->recv = app_recv;
    tp->close = app_close;
    tp->destroy = app_destroy;
    return tp;
}

void dnstt_udp_transport_destroy(dnstt_udp_transport *tp) {
    if (!tp) return;
    if (tp->destroy) tp->destroy(tp->ctx);
    free(tp);
}

/* ---------- pompa relay ---------- */
typedef struct {
    dnstt_enet_stream *st;
    const dnstt_udp_transport *udp;
    uint64_t *down;   /* byte payload server->client (di sini: transport -> stream) */
} udp_to_stream_ctx;

/* Tulis satu frame relay ke stream, bertahap paling banyak
 * DNSTT_UDP_RELAY_WRITE_CHUNK byte per panggilan smux_write, supaya
 * frame besar tidak menahan jalur tulis lama. Pemotongan di sini
 * TIDAK mengubah format: enet adalah aliran byte, penerima
 * (dnstt_enet_read) merangkai kembali potongan jadi satu frame utuh.
 * Bila frame melebihi satu potongan, dicatat di log (bukan diam-diam).
 * Return 0 ok, -1 bila tulis gagal di tengah jalan. */
static int relay_write_chunked(dnstt_enet_stream *st, const uint8_t *frame, size_t flen) {
    if (flen > DNSTT_UDP_RELAY_WRITE_CHUNK)
        fputs(".\n", stderr);
    size_t off = 0;
    while (off < flen) {
        size_t chunk = flen - off;
        if (chunk > DNSTT_UDP_RELAY_WRITE_CHUNK) chunk = DNSTT_UDP_RELAY_WRITE_CHUNK;
        if (dnstt_enet_write(st, frame + off, chunk) != 0) return -1;
        off += chunk;
    }
    return 0;
}

int dnstt_udp_relay_send_frame(dnstt_enet_stream *st, const uint8_t ip[4], uint16_t port,
                               const uint8_t *payload, size_t len) {
    if (!st || !ip || len > DNSTT_UDP_RELAY_MAX_PAYLOAD) return -1;
    if (len > 0 && !payload) return -1;
    uint8_t *frame = malloc(DNSTT_UDP_RELAY_FRAME_HDR + len);
    if (!frame) return -1;
    long flen = dnstt_udp_frame_encode(ip, port, payload, len, frame,
                                       DNSTT_UDP_RELAY_FRAME_HDR + len);
    if (flen < 0) { free(frame); return -1; }
    int rc = relay_write_chunked(st, frame, (size_t)flen);
    free(frame);
    return rc;
}

int dnstt_udp_relay_send_frame_try(dnstt_enet_stream *st, const uint8_t ip[4], uint16_t port,
                                   const uint8_t *payload, size_t len) {
    if (!st || !ip || len > DNSTT_UDP_RELAY_MAX_PAYLOAD) return -1;
    if (len > 0 && !payload) return -1;
    uint8_t *frame = malloc(DNSTT_UDP_RELAY_FRAME_HDR + len);
    if (!frame) return -1;
    long flen = dnstt_udp_frame_encode(ip, port, payload, len, frame,
                                       DNSTT_UDP_RELAY_FRAME_HDR + len);
    if (flen < 0) { free(frame); return -1; }
    /* Sekali jalan, tanpa potongan bertahap: try_all mengembalikan -1
     * tanpa mengirim apa pun bila frame tidak muat utuh (lihat
     * dnstt_enet_write_try_all) — frame setengah terkirim merusak
     * framing di penerima. */
    int rc = dnstt_enet_write_try_all(st, frame, (size_t)flen);
    free(frame);
    return rc;
}

static void *udp_to_stream_main(void *arg) {
    udp_to_stream_ctx *c = arg;
    uint8_t *frame = malloc(DNSTT_UDP_RELAY_FRAME_HDR + DNSTT_UDP_RELAY_MAX_PAYLOAD);
    if (!frame) { dnstt_enet_close_stream(c->st); return NULL; }
    for (;;) {
        uint8_t ip[4]; uint16_t port;
        size_t n = 0;
        int rc = c->udp->recv(c->udp->ctx, ip, &port,
                              frame + DNSTT_UDP_RELAY_FRAME_HDR,
                              DNSTT_UDP_RELAY_MAX_PAYLOAD, &n, 200);
        if (rc < 0) break;    /* transport ditutup / error: berhenti */
        if (rc == 0) continue; /* timeout: cek lagi */
        /* rc == 1: datagram diterima; n BOLEH 0 (datagram kosong). */
        long flen = dnstt_udp_frame_encode(ip, port, frame + DNSTT_UDP_RELAY_FRAME_HDR,
                                           n, frame,
                                           DNSTT_UDP_RELAY_FRAME_HDR + DNSTT_UDP_RELAY_MAX_PAYLOAD);
        if (flen < 0) continue;   /* tak mungkin (recv sudah membatasi cap) */
        if (relay_write_chunked(c->st, frame, (size_t)flen) != 0) break;
        if (c->down) __atomic_add_fetch(c->down, (uint64_t)n, __ATOMIC_RELAXED);
    }
    free(frame);
    /* Bangunkan pembaca stream (arah berlawanan) supaya serve kembali. */
    dnstt_enet_close_stream(c->st);
    return NULL;
}

int dnstt_udp_relay_serve_rate(dnstt_enet_stream *st,
                               const dnstt_udp_transport *udp,
                               uint64_t *up, uint64_t *down,
                               dnstt_udp_rate *bucket) {
    /* Bucket lokal bila pemanggil tidak memberi bucket bersama
     * sesi: relay tetap kena blokir + rate-limit yang sama. */
    dnstt_udp_rate local_bucket;
    int own_bucket = 0;
    if (!bucket) {
        dnstt_udp_rate_init(&local_bucket, DNSTT_UDP_RATE_PKT_PER_SEC,
                            DNSTT_UDP_RATE_PKT_BURST,
                            DNSTT_UDP_RATE_BYTE_PER_SEC,
                            DNSTT_UDP_RATE_BYTE_BURST);
        bucket = &local_bucket;
        own_bucket = 1;
    }
    udp_to_stream_ctx tctx = { st, udp, down };
    pthread_t t;
    if (pthread_create(&t, NULL, udp_to_stream_main, &tctx) != 0) return -1;
    uint8_t hdr[DNSTT_UDP_RELAY_FRAME_HDR];
    uint8_t *payload = malloc(DNSTT_UDP_RELAY_MAX_PAYLOAD);
    if (!payload) {
        udp->close(udp->ctx);
        pthread_join(t, NULL);
        if (own_bucket) dnstt_udp_rate_destroy(bucket);
        return -1;
    }
    for (;;) {
        /* Baca persis header frame; FIN/error di tengah = selesai. */
        long h = dnstt_enet_read(st, hdr, sizeof hdr);
        if (h != (long)sizeof hdr) break;
        uint8_t ip[4]; uint16_t port, plen;
        if (dnstt_udp_frame_decode_hdr(hdr, ip, &port, &plen) != 0) break;
        /* Frame rusak (panjang > batas): tutup stream, jangan coba
         * resync — batas datagram berikutnya sudah tak bisa dipercaya. */
        long r = dnstt_enet_read(st, payload, plen);
        if (r != plen) break;
        /* Egress relay = kebijakan yang sama dengan datagram:
         * tujuan terblokir / kena rate-limit dibuang + dihitung
         * di bucket sesi, relay tetap jalan. Tanpa ini fallback
         * client ke relay mengalahkan blokir keamanan server. */
        if (dnstt_udp_dst_blocked(ip, port)) {
            dnstt_udp_rate_blocked_inc(bucket);
            continue;
        }
        {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint32_t now_ms = (uint32_t)((uint64_t)ts.tv_sec * 1000 +
                                         (uint64_t)ts.tv_nsec / 1000000);
            if (!dnstt_udp_rate_allow(bucket, plen, now_ms)) continue;
        }
        if (udp->send(udp->ctx, ip, port, payload, plen) == 0 && up)
            __atomic_add_fetch(up, (uint64_t)plen, __ATOMIC_RELAXED);
        /* send gagal = datagram itu dibuang; relay tetap jalan. */
    }
    free(payload);
    udp->close(udp->ctx);   /* bangunkan thread recv */
    pthread_join(t, NULL);
    if (own_bucket) dnstt_udp_rate_destroy(bucket);
    return 0;
}
int dnstt_udp_relay_serve(dnstt_enet_stream *st,
                          const dnstt_udp_transport *udp,
                          uint64_t *up, uint64_t *down) {
    return dnstt_udp_relay_serve_rate(st, udp, up, down, NULL);
}
