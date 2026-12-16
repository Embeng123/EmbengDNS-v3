#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <fcntl.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <time.h>
#include <netinet/tcp.h>
#include "dnstt_socks5.h"

#define S5_VER 0x05
#define S5_NOAUTH 0x00
#define S5_NO_ACCEPTABLE 0xFF
#define S5_CMD_CONNECT 0x01
#define S5_REP_OK 0
#define S5_REP_FAIL 1
#define S5_REP_UNREACHABLE 4   /* host tak terjangkau (resolve gagal / ENETUNREACH) */
#define S5_REP_REFUSED 5       /* koneksi ditolak (ECONNREFUSED) */
#define S5_REP_CMD 7           /* perintah tidak didukung (BIND / UDP ASSOCIATE) */
#define S5_REP_ATYP 8          /* tipe alamat tidak didukung */
#define S5_ATYP_V4 1
#define S5_ATYP_DOMAIN 3
#define S5_ATYP_V6 4

/* Baca tepat n byte (atau -1 bila EOF/error/timeout). */
static int read_exact(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}
/* Balasan handshake SOCKS5 hanya 2/10 byte dan klien menunggu balasan
 * itu sebelum mengirim CONNECT. Matikan Nagle supaya byte kecil ini
 * tidak ditahan di socket loopback; kegagalan setsockopt tidak fatal. */
static void set_tcp_nodelay(int fd) {
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}
/* Tulis semua byte (atau -1). */
static int write_all(int fd, const uint8_t *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = send(fd, buf + off, n - off, 0);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}
/* Kirim reply SOCKS5: [VER, REP, RSV=0, ATYP=1, 0.0.0.0, 0].
 * BND diisi 0.0.0.0:0 — client (SocksServer.kt) hanya memeriksa REP. */
static int send_reply(int fd, uint8_t rep) {
    uint8_t r[10] = { S5_VER, rep, 0, S5_ATYP_V4, 0, 0, 0, 0, 0, 0 };
    return write_all(fd, r, sizeof r);
}
/* Dial dengan tenggat (ms): non-blocking connect + select. Return fd
 * (>=0) bila terhubung, -1 bila gagal (errno = alasan terakhir). */
static int dial_timeout(const struct sockaddr *sa, socklen_t slen, int timeout_ms) {
    int fd = socket(sa->sa_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    set_tcp_nodelay(fd);
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int rc = connect(fd, sa, slen);
    if (rc != 0 && errno != EINPROGRESS) { int e = errno; close(fd); errno = e; return -1; }
    if (rc != 0) {
        fd_set wf; FD_ZERO(&wf); FD_SET(fd, &wf);
        struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
        rc = select(fd + 1, NULL, &wf, NULL, &tv);
        if (rc <= 0) { close(fd); errno = (rc == 0) ? ETIMEDOUT : errno; return -1; }
        int err = 0; socklen_t elen = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
            close(fd); errno = err ? err : ECONNREFUSED; return -1;
        }
    }
    if (flags >= 0) fcntl(fd, F_SETFL, flags);   /* kembali blocking */
    return fd;
}
/* Petakan errno dial ke kode reply SOCKS5 (hanya 1/4/5 yang dipakai). */
static uint8_t rep_for_errno(int e) {
    if (e == ECONNREFUSED) return S5_REP_REFUSED;
    if (e == EHOSTUNREACH || e == ENETUNREACH) return S5_REP_UNREACHABLE;
    return S5_REP_FAIL;
}

/* Jam monotonik ms untuk anggaran total dial. */
static uint64_t now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
/* getaddrinfo berbatas waktu (audit 2026-12-12): getaddrinfo blocking
 * tanpa timeout bisa menggantung thread koneksi ber menit-menit saat
 * resolver macet. Jalankan di thread resolver sendiri dan tunggu
 * maks timeout_ms; bila lewat, thread itu DITINGGAL (detached) dan
 * membersihkan hasilnya sendiri saat akhirnya kembali — tidak ada
 * use-after-free: kepemilikan job dihitung refs (penunggu + pekerja),
 * yang terakhir melepas yang membebaskan. Jumlah thread resolver
 * yang tertinggal dibatasi batas koneksi aktif di accept loop.
 * Return 0 + *res_out bila resolve selesai (gai boleh != 0),
 * -1 bila timeout/gagal buat thread. */
typedef struct {
    char host[256]; char port[8];
    struct addrinfo *res; int gai; int done; int refs;
    pthread_mutex_t mu; pthread_cond_t cond;
} resolve_job;
static void resolve_job_release(resolve_job *j) {
    /* panggil dengan j->mu terkunci; membebaskan bila refs habis */
    if (--j->refs > 0) { pthread_mutex_unlock(&j->mu); return; }
    struct addrinfo *res = j->res;
    pthread_mutex_unlock(&j->mu);
    if (res) freeaddrinfo(res);
    pthread_mutex_destroy(&j->mu);
    pthread_cond_destroy(&j->cond);
    free(j);
}
static void *resolve_worker(void *arg) {
    resolve_job *j = arg;
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_ADDRCONFIG; /* VPS tanpa IPv6 global: jangan tawarkan AAAA */
    int gai = getaddrinfo(j->host, j->port, &hints, &res);
    pthread_mutex_lock(&j->mu);
    j->res = res; j->gai = gai; j->done = 1;
    pthread_cond_broadcast(&j->cond);
    resolve_job_release(j);   /* melepas kunci + mungkin membebaskan */
    return NULL;
}
static int resolve_timeout(const char *host, const char *port, int timeout_ms,
                           struct addrinfo **res_out) {
    *res_out = NULL;
    resolve_job *j = calloc(1, sizeof *j);
    if (!j) return -1;
    snprintf(j->host, sizeof j->host, "%s", host);
    snprintf(j->port, sizeof j->port, "%s", port);
    j->refs = 2;   /* penunggu + pekerja */
    pthread_mutex_init(&j->mu, NULL);
    pthread_cond_init(&j->cond, NULL);
    pthread_t t;
    if (pthread_create(&t, NULL, resolve_worker, j) != 0) {
        j->refs = 1;
        pthread_mutex_lock(&j->mu);
        resolve_job_release(j);
        return -1;
    }
    pthread_detach(t);
    struct timespec rt; clock_gettime(CLOCK_REALTIME, &rt);
    rt.tv_sec += timeout_ms / 1000;
    rt.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (rt.tv_nsec >= 1000000000L) { rt.tv_sec++; rt.tv_nsec -= 1000000000L; }
    pthread_mutex_lock(&j->mu);
    while (!j->done) {
        if (pthread_cond_timedwait(&j->cond, &j->mu, &rt) != 0) break;
    }
    int rc = -1;
    if (j->done && j->gai == 0 && j->res) { *res_out = j->res; j->res = NULL; rc = 0; }
    resolve_job_release(j);
    return rc;
}
/* Keepalive TCP: peer mati diam-diam terdeteksi kernel, pompa tidak
 * menggantung selamanya menunggu recv dari koneksi yang sudah mati
 * di tengah jalan. */
static void set_keepalive(int fd) {
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
#ifdef TCP_KEEPIDLE
    int idle = 60, intvl = 15, cnt = 4;
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof intvl);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof cnt);
#endif
}
/* Batas koneksi aktif (audit 2026-12-12): tiap koneksi = 2 thread +
 * 2 fd; tanpa batas, connect-gagal beruntun / client macet menumpuk
 * thread+fd sampai habis. Di atas batas, koneksi baru ditutup
 * langsung di accept loop. */
static volatile int g_active_conns;
static int conn_acquire(void) {
    int cur = __atomic_add_fetch(&g_active_conns, 1, __ATOMIC_RELAXED);
    if (cur > DNSTT_SOCKS5_MAX_CONN) {
        __atomic_sub_fetch(&g_active_conns, 1, __ATOMIC_RELAXED);
        return -1;
    }
    return 0;
}
static void conn_release(void) { __atomic_sub_fetch(&g_active_conns, 1, __ATOMIC_RELAXED); }

typedef struct { int from, to; } pump_arg;
static void *pump_one(void *arg) {
    pump_arg *p = arg;
    uint8_t buf[16384];
    for (;;) {
        ssize_t n = recv(p->from, buf, sizeof buf, 0);
        if (n <= 0) {
            if (n < 0) fprintf(stderr, "embengdns-socks5: pompa recv errno=%d\n", errno);
            break;
        }
        size_t off = 0;
        while (off < (size_t)n) {
            ssize_t w = send(p->to, buf + off, (size_t)n - off, 0);
            if (w <= 0) goto done;
            off += (size_t)w;
        }
    }
done:
    shutdown(p->to, SHUT_WR);
    free(p);
    return NULL;
}

/* Satu koneksi SOCKS5: greeting -> CONNECT -> pompa. Jalan di thread
 * detached sendiri; menutup kedua fd saat selesai. */
static void *socks5_conn(void *arg) {
    int fd = *(int *)arg;
    free(arg);
    int up = -1;
    set_tcp_nodelay(fd);
    /* Tenggat hanya untuk fase jabat tangan; dihapus sesudah CONNECT. */
    struct timeval tv = { DNSTT_SOCKS5_HANDSHAKE_TIMEOUT_MS / 1000,
                          (DNSTT_SOCKS5_HANDSHAKE_TIMEOUT_MS % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    /* --- greeting: [VER, NMETHODS, METHODS...] --- */
    uint8_t g[2];
    if (read_exact(fd, g, 2) != 0) goto out;
    if (g[0] != S5_VER || g[1] == 0) goto out;   /* versi salah / tanpa metode */
    uint8_t methods[256];
    if (read_exact(fd, methods, g[1]) != 0) goto out;
    int noauth = 0;
    for (int i = 0; i < g[1]; i++) if (methods[i] == S5_NOAUTH) noauth = 1;
    if (!noauth) { uint8_t r[2] = { S5_VER, S5_NO_ACCEPTABLE }; write_all(fd, r, 2); goto out; }
    { uint8_t r[2] = { S5_VER, S5_NOAUTH }; if (write_all(fd, r, 2) != 0) goto out; }

    /* --- request: [VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT] --- */
    uint8_t h[4];
    if (read_exact(fd, h, 4) != 0) goto out;
    if (h[0] != S5_VER) goto out;
    if (h[1] != S5_CMD_CONNECT) { send_reply(fd, S5_REP_CMD); goto out; }  /* BIND/UDP ASSOCIATE ditolak */
    {
        char host[256] = {0};
        uint16_t dport = 0;
        struct sockaddr_storage ss;
        socklen_t slen = 0;
        int have_ss = 0;   /* 1 = alamat tujuan sudah di ss, tinggal dial */
        if (h[3] == S5_ATYP_V4) {
            uint8_t a[4], p[2];
            if (read_exact(fd, a, 4) != 0 || read_exact(fd, p, 2) != 0) goto out;
            struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
            memset(sin, 0, sizeof *sin);
            sin->sin_family = AF_INET;
            memcpy(&sin->sin_addr, a, 4);
            sin->sin_port = htons((uint16_t)((p[0] << 8) | p[1]));
            slen = sizeof *sin;
            have_ss = 1;
            inet_ntop(AF_INET, a, host, sizeof host);
            dport = ntohs(sin->sin_port);
        } else if (h[3] == S5_ATYP_DOMAIN) {
            uint8_t len;
            if (read_exact(fd, &len, 1) != 0) goto out;
            if (len == 0) goto out;
            if (read_exact(fd, (uint8_t *)host, len) != 0) goto out;
            host[len] = 0;
            uint8_t p[2];
            if (read_exact(fd, p, 2) != 0) goto out;
            dport = (uint16_t)((p[0] << 8) | p[1]);
            char pstr[8];
            snprintf(pstr, sizeof pstr, "%u", dport);
            /* Anggaran TOTAL resolve+dial (audit 2026-12-12): dulu
             * getaddrinfo tanpa batas + dial 10 dtk PER alamat
             * berurutan bisa >60 dtk menggantung satu thread.
             * Sekarang total maks CONNECT_TIMEOUT_MS: resolve maks
             * RESOLVE_TIMEOUT_MS di dalamnya, sisa anggaran dibagi
             * rata ke alamat yang belum dicoba (satu alamat = dapat
             * seluruh sisa; banyak alamat blackhole tidak memakan
             * semuanya di alamat pertama). */
            uint64_t deadline = now_ms() + DNSTT_SOCKS5_CONNECT_TIMEOUT_MS;
            struct addrinfo *res = NULL;
            if (resolve_timeout(host, pstr, DNSTT_SOCKS5_RESOLVE_TIMEOUT_MS, &res) != 0) {
                send_reply(fd, S5_REP_UNREACHABLE); goto out;
            }
            int naddr = 0;
            for (struct addrinfo *ai = res; ai; ai = ai->ai_next) naddr++;
            int saved = ECONNREFUSED;
            /* IPv4 dulu, IPv6 belakangan: VPS lapangan tanpa IPv6
             * publik, SYN v6 yang blackhole membakar anggaran
             * sebelum alamat v4 yang jalan dicoba. */
            for (int pass = 0; pass < 2 && up < 0; pass++) {
                int left = naddr;
                for (struct addrinfo *ai = res; ai; ai = ai->ai_next, left--) {
                    if ((pass == 0) != (ai->ai_family == AF_INET)) continue;
                    uint64_t now = now_ms();
                    if (now >= deadline) { saved = ETIMEDOUT; break; }
                    int budget = (int)((deadline - now) / (uint64_t)(left > 0 ? left : 1));
                    if (budget < 1000) budget = 1000;
                    up = dial_timeout(ai->ai_addr, ai->ai_addrlen, budget);
                    if (up >= 0) break;
                    saved = errno;
                }
            }
            freeaddrinfo(res);
            if (up < 0) { fprintf(stderr, "embengdns-socks5: CONNECT atyp=3 gagal rep=%d errno=%d\n", rep_for_errno(saved), saved); send_reply(fd, rep_for_errno(saved)); goto out; }
        } else if (h[3] == S5_ATYP_V6) {
            uint8_t a[16], p[2];
            if (read_exact(fd, a, 16) != 0 || read_exact(fd, p, 2) != 0) goto out;
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
            memset(sin6, 0, sizeof *sin6);
            sin6->sin6_family = AF_INET6;
            memcpy(&sin6->sin6_addr, a, 16);
            sin6->sin6_port = htons((uint16_t)((p[0] << 8) | p[1]));
            slen = sizeof *sin6;
            have_ss = 1;
            inet_ntop(AF_INET6, a, host, sizeof host);
            dport = ntohs(sin6->sin6_port);
        } else {
            send_reply(fd, S5_REP_ATYP);
            goto out;
        }
        if (have_ss) {
            /* ATYP IPv4/IPv6 mentah: dial langsung (satu alamat).
             * IPv6 dibatasi 2,5 dtk: di VPS tanpa IPv6, literal v6
             * (Telegram DC/cache AAAA) yang blackhole menahan
             * fallback IPv4 aplikasi sampai 10 dtk per percobaan. */
            int dto = h[3] == S5_ATYP_V6 ? 2500 : DNSTT_SOCKS5_CONNECT_TIMEOUT_MS;
            up = dial_timeout((struct sockaddr *)&ss, slen, dto);
            if (up < 0) {
                fprintf(stderr, "embengdns-socks5: CONNECT atyp=%d gagal rep=%d errno=%d\n",
                        h[3], rep_for_errno(errno), errno);
                send_reply(fd, rep_for_errno(errno)); goto out;
            }
        }
        /* Sukses dilog per ATYP saja (tanpa host:port, privasi):
         * ketiadaan baris CONNECT di jurnal PR28 tidak bisa
         * membedakan dial sukses vs CONNECT tak pernah tiba. */
        fprintf(stderr, "embengdns-socks5: CONNECT atyp=%d ok\n", h[3]);
        (void)host; (void)dport;
    }

    /* --- CONNECT sukses: balas [5,0,...] lalu pompa dua arah --- */
    if (send_reply(fd, S5_REP_OK) != 0) goto out;
    /* Tenggat jabat tangan diganti timeout idle pompa (audit
     * 2026-12-12): dulu dihapus total, pompa join tanpa batas —
     * koneksi yang macet/mati diam-diam menggantung 2 thread+2 fd
     * selamanya. Sekarang kedua arah punya SO_RCVTIMEO/SNDTIMEO
     * IDLE_TIMEOUT_MS (recv/send yang diam selama itu = tutup;
     * aktivitas apa pun meresetnya, jadi sesi panjang yang hidup —
     * SSH dengan keepalive, unduhan, streaming — tidak terpengaruh)
     * + TCP keepalive untuk peer yang mati di tengah jalan. Join
     * pompa dengan demikian selalu kembali paling lambat sekitar
     * satu timeout idle sesudah arah lain berakhir. */
    {
        struct timeval idle = { DNSTT_SOCKS5_IDLE_TIMEOUT_MS / 1000,
                                (DNSTT_SOCKS5_IDLE_TIMEOUT_MS % 1000) * 1000 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &idle, sizeof idle);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &idle, sizeof idle);
        setsockopt(up, SOL_SOCKET, SO_RCVTIMEO, &idle, sizeof idle);
        setsockopt(up, SOL_SOCKET, SO_SNDTIMEO, &idle, sizeof idle);
        set_keepalive(fd);
        set_keepalive(up);
    }
    /* Pola pompa sama seperti handle_stream di dnstt_server.c: thread
     * bantu upstream->client + loop utama client->upstream. Sesudah
     * loop utama berakhir, shutdown tulis ke tujuan (FIN) lalu join:
     * peer yang baik menutup sisinya saat melihat EOF, jadi thread
     * pompa selesai dan join kembali. */
    {
        pump_arg *pa = malloc(sizeof *pa);
        if (!pa) goto out;
        pa->from = up; pa->to = fd;
        pthread_t t;
        if (pthread_create(&t, NULL, pump_one, pa) != 0) { free(pa); goto out; }
        uint8_t buf[16384];
        for (;;) {
            ssize_t n = recv(fd, buf, sizeof buf, 0);
            if (n <= 0) {
                if (n < 0) fprintf(stderr, "embengdns-socks5: pompa utama recv errno=%d\n", errno);
                break;
            }
            size_t off = 0;
            while (off < (size_t)n) {
                ssize_t w = send(up, buf + off, (size_t)n - off, 0);
                if (w <= 0) goto pump_done;
                off += (size_t)w;
            }
        }
    pump_done:
        shutdown(up, SHUT_WR);
        pthread_join(t, NULL);
    }
out:
    if (up >= 0) close(up);
    close(fd);
    conn_release();
    return NULL;
}

/* Accept loop: satu thread detached; tiap koneksi dilempar ke thread
 * detached sendiri. */
static void *accept_main(void *arg) {
    int lfd = *(int *)arg;
    free(arg);
    for (;;) {
        struct sockaddr_in cli; socklen_t clen = sizeof cli;
        int cfd = accept(lfd, (struct sockaddr *)&cli, &clen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "embengdns-socks5: accept gagal: %s\n", strerror(errno));
            continue;
        }
        if (conn_acquire() != 0) { close(cfd); continue; }   /* penuh: tolak cepat */
        int *pfd = malloc(sizeof *pfd);
        if (!pfd) { conn_release(); close(cfd); continue; }
        *pfd = cfd;
        pthread_t t;
        if (pthread_create(&t, NULL, socks5_conn, pfd) != 0) { free(pfd); conn_release(); close(cfd); continue; }
        pthread_detach(t);
    }
    return NULL;
}

int dnstt_socks5_start(const char *host, int port) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        fprintf(stderr, "embengdns-socks5: socket gagal: %s\n", strerror(errno));
        return -1;
    }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        fprintf(stderr, "embengdns-socks5: host tidak valid: %s\n", host);
        close(lfd);
        return -1;
    }
    if (bind(lfd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        fprintf(stderr, "embengdns-socks5: bind %s:%d gagal: %s (3proxy masih jalan?)\n",
                host, port, strerror(errno));
        close(lfd);
        return -1;
    }
    if (listen(lfd, 128) != 0) {
        fprintf(stderr, "embengdns-socks5: listen gagal: %s\n", strerror(errno));
        close(lfd);
        return -1;
    }
    struct sockaddr_in bound; socklen_t blen = sizeof bound;
    int bound_port = port;
    if (getsockname(lfd, (struct sockaddr *)&bound, &blen) == 0)
        bound_port = ntohs(bound.sin_port);
    int *pfd = malloc(sizeof *pfd);
    if (!pfd) { close(lfd); return -1; }
    *pfd = lfd;
    pthread_t t;
    if (pthread_create(&t, NULL, accept_main, pfd) != 0) {
        free(pfd); close(lfd);
        fprintf(stderr, "embengdns-socks5: thread accept gagal\n");
        return -1;
    }
    pthread_detach(t);
    fprintf(stderr, "embengdns-socks5: mendengarkan %s:%d (pengganti 3proxy)\n", host, bound_port);
    return bound_port;
}
