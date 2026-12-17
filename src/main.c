#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>
#include <sys/socket.h>
#include "dnstt_session.h"
#include "dnstt_enet.h"
#include "dnstt_tunnels.h"
#include "dnstt_udp_relay.h"
#include "dgram_udp_io.h" /* pompa datagram 18081 (start_dgram_pump) */
#include "dnstt_decoy.h"  /* query pendamping berkala (client saja) */
/* Watermark pemilik: sengaja ditanam sebagai string di dalam binary,
 * tetap terbaca pakai `strings` walaupun binary di-strip / APK dibongkar.
 * Jangan dihapus — ini penanda kepemilikan Embeng. */
__attribute__((used)) static const char embengdns_signature[] =
    "embengdns.so :: EmbengDNS engine :: (c) Embeng :: slowdns-c-port";
/* ---------- transport UDP ---------- */
/* 1 soket UDP TANPA connect(), sama seperti DNSTT ori (Go):
 * `net.ListenUDP` + `ReadFrom`, balasan dari IP mana pun diterima.
 * Sebelumnya 4 soket ala Tomato Tunnel, masing-masing di-connect() ke
 * resolver — soket yang di-connect() hanya menerima balasan dari IP:port
 * yang sama persis, jadi kalau resolver operator membalas lewat IP/port
 * lain (load balancer / anycast), kernel membuang balasan itu diam-diam
 * tanpa error. Persis gejala lapangan: handshake lolos (balasan sedikit),
 * fase data macet total (naik 21 B, turun 570 B beku). Buffer terima besar
 * (4 MB) supaya jawaban yang datang beruntun tidak kebuang sebelum dibaca
 * (bawaan sistem cuma ~200 KB).
 * R6 (UDP sockets): SATU transport boleh memakai N soket (1/2/4, bawaan
 * 1 = perilaku lama) — TETAP tanpa connect(), jadi balasan dari IP mana
 * pun tetap diterima di soket mana pun. Bedanya dengan percobaan 4-soket
 * lama yang dibuang: dulu tiap soket di-connect() ke resolver, sehingga
 * balasan dari IP lain dibuang kernel. Kueri disebar round-robin;
 * pencocokan jawaban TIDAK lewat port sumber (lewat DNS ID + kunci
 * sesi Noise — lihat recv_main di dnstt_session.c), jadi soket mana
 * pun boleh mengirim kueri mana pun. */
#define DNSTT_USOCKS_MAX 4
struct udp_ctx {
    int fds[DNSTT_USOCKS_MAX]; /* soket-soket kirim/terima transport ini */
    int nfds;                  /* 1..4, bawaan 1 */
    unsigned next;             /* counter round-robin kirim */
    struct sockaddr_storage resolver;
    socklen_t resolver_len;
};
static int udp_send(void *ctx, const uint8_t *wire, size_t len) {
    struct udp_ctx *u = ctx;
    /* Round-robin antar soket (di bawah send_mu pemanggil, jadi
     * aman dari race). N=1: selalu fds[0], sama persis seperti dulu. */
    int fd = u->fds[u->next++ % (unsigned)u->nfds];
    return sendto(fd, wire, len, 0,
                  (struct sockaddr *)&u->resolver, u->resolver_len) == (ssize_t)len ? 0 : -1;
}
static int udp_recv(void *ctx, uint8_t *wire, size_t cap, int timeout_ms) {
    struct udp_ctx *u = ctx;
    struct pollfd pfds[DNSTT_USOCKS_MAX];
    for (int i = 0; i < u->nfds; i++) {
        pfds[i].fd = u->fds[i];
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
    }
    int r = poll(pfds, (nfds_t)u->nfds, timeout_ms);
    if (r == 0) return 0;
    if (r < 0) return -1;
    for (int i = 0; i < u->nfds; i++) {
        if (pfds[i].revents & POLLIN) {
            /* recvfrom: terima balasan dari alamat mana pun, jangan cek pengirim
             * (ala Go ReadFrom) — resolver operator bisa membalas dari IP lain. */
            ssize_t n = recvfrom(pfds[i].fd, wire, cap, 0, NULL, NULL);
            if (n > 0) return (int)n;
            /* Soket transport non-blocking (pencegahan #65-LOG2): EAGAIN /
             * EWOULDBLOCK / EINTR berarti "belum ada data", bukan error —
             * kembalikan 0 supaya recv_main lanjut (bukan -1). Error lain
             * tetap -1. */
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
            return -1;
        }
    }
    return 0;
}
static int resolve_udp(const char *addr, struct udp_ctx *u, int nsocks) {
    char host[256], port[32];
    const char *colon = strrchr(addr, ':');
    if (!colon) return -1;
    snprintf(host, sizeof host, "%.*s", (int)(colon - addr), addr);
    snprintf(port, sizeof port, "%s", colon + 1);
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET; hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host[0] ? host : NULL, port, &hints, &res) != 0 || !res) return -1;
    u->nfds = 0;
    u->next = 0;
    for (int i = 0; i < DNSTT_USOCKS_MAX; i++) u->fds[i] = -1;
    /* Satu soket per "jalur port" — semuanya tanpa connect(), alamat
     * resolver yang sama dipakai sendto tiap soket. */
    for (int i = 0; i < nsocks; i++) {
        int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (fd < 0) goto fail;
        /* PENCEGAHAN #65-LOG2: soket transport non-blocking supaya sendto
         * tidak menggantung send_mu bila buffer kirim penuh (satu-satunya
         * pemblokiran tersisa di jalur kirim). recv_main memperlakukan
         * udp_recv == 0 sebagai "tidak ada data, lanjut", jadi EAGAIN
         * aman (lihat udp_recv di atas). */
        int tfl = fcntl(fd, F_GETFL);
        if (tfl >= 0) fcntl(fd, F_SETFL, tfl | O_NONBLOCK);
        /* Perbesar buffer sebisanya; kernel memotong ke batas sistem
         * (rmem_max) bila lebih kecil — abaikan kegagalan. */
        int rcvbuf = 4 * 1024 * 1024, sndbuf = 1 * 1024 * 1024;
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf);
        u->fds[i] = fd;
    }
    /* Sengaja TIDAK connect(): alamat resolver disimpan untuk sendto,
     * balasan diterima dari mana pun (lihat komentar di atas). */
    memcpy(&u->resolver, res->ai_addr, res->ai_addrlen);
    u->resolver_len = res->ai_addrlen;
    u->nfds = nsocks;
    freeaddrinfo(res);
    return 0;
fail:
    for (int i = 0; i < DNSTT_USOCKS_MAX; i++)
        if (u->fds[i] >= 0) close(u->fds[i]);
    freeaddrinfo(res);
    return -1;
}
/* ---------- forwarding lokal <-> enet (terowongan paralel) ---------- */
/* N terowongan DNSTT ke server yang sama (default 2, maks 7, argumen
 * -t). Tiap terowongan punya sesi Noise/KCP/enet sendiri dan
 * soket UDP sendiri. Tiap koneksi TCP lokal baru diarahkan ke salah
 * satu terowongan secara round-robin (open_stream_any) — bila satu
 * terowongan mati, ia ditandai mati dan koneksi berikut memakai yang
 * lain; koneksi yang sudah jalan di terowongan yang mati ikut putus,
 * tapi terowongan lain tetap jalan. */
static dnstt_tunnels *g_tunnels;
/* Kesehatan per terowongan (2026-12-17, log lapangan: satu sesi
 * nyangkut - stream turun 12 B, retrans naik - sementara sesi lain
 * sehat; stream baru terus masuk ke yang nyangkut, ping ikut gagal).
 * Bukti tidak sehat harus BERUNTUN supaya jalur lossy sesaat tidak
 * dibunuh: (a) >=3 stream berturut-turut berakhir tanpa satu byte
 * pun turun padahal ada kiriman dan umurnya >=4 dtk, dalam 60 dtk;
 * atau (b) unacked >0 selama >=8 dtk, retrans naik >=3, dan byte
 * turun tidak bergerak. Yang tidak sehat dilewati pick() (stream
 * baru ke yang sehat) lalu disambung ulang sendiri oleh watchdog
 * di bawah, tanpa memutus terowongan sehat. Pulih sendiri bila ada
 * byte turun lagi / sesudah reconnect berhasil. */
static dnstt_session *g_sess[DNSTT_TUNNELS_MAX];
static dnstt_dns_transport *g_tp[DNSTT_TUNNELS_MAX];
static char g_domain[256];
static uint8_t g_psk[32];
static dnstt_mode g_mode = DNSTT_MODE_AUTO;
static int g_mtu = -1, g_edns_given = 0, g_edns_arg = 0;
static int g_ntunnels = 0, g_services_idx = -1;
static pthread_mutex_t g_health_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_fail_streak[DNSTT_TUNNELS_MAX];
static int g_reconnecting[DNSTT_TUNNELS_MAX];
static long long g_last_fail_ms[DNSTT_TUNNELS_MAX];
static long long g_unhealthy_since[DNSTT_TUNNELS_MAX];
static long long g_last_reconnect_ms[DNSTT_TUNNELS_MAX]; static int g_reconnect_tries[DNSTT_TUNNELS_MAX];;
static atomic_llong g_bytes_down[DNSTT_TUNNELS_MAX];
static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static void health_mark_unhealthy(int idx, const char *why) {
    if (idx < 0 || idx >= DNSTT_TUNNELS_MAX || !g_tunnels) return;
    int first = 0;
    pthread_mutex_lock(&g_health_mu);
    if (!g_unhealthy_since[idx]) { g_unhealthy_since[idx] = now_ms(); first = 1; }
    pthread_mutex_unlock(&g_health_mu);
    dnstt_tunnels_set_unhealthy(g_tunnels, idx, 1);
    if (first)
        fprintf(stderr, "tunnel %d tidak sehat (%s): stream baru dialihkan, reconnect menyusul\n", idx, why);
}
static void health_success(int idx) {
    if (idx < 0 || idx >= DNSTT_TUNNELS_MAX || !g_tunnels) return;
    int recover = 0;
    pthread_mutex_lock(&g_health_mu);
    g_fail_streak[idx] = 0;
    if (g_unhealthy_since[idx] && !g_reconnecting[idx]) {
        g_unhealthy_since[idx] = 0;
        recover = 1;
    }
    pthread_mutex_unlock(&g_health_mu);
    if (recover) {
        dnstt_tunnels_set_unhealthy(g_tunnels, idx, 0);
        fprintf(stderr, "tunnel %d pulih (data turun lagi)\n", idx);
    }
}
static void health_failure(int idx) {
    if (idx < 0 || idx >= DNSTT_TUNNELS_MAX) return;
    long long now = now_ms();
    int streak;
    pthread_mutex_lock(&g_health_mu);
    if (now - g_last_fail_ms[idx] > 60000) g_fail_streak[idx] = 0;
    g_last_fail_ms[idx] = now;
    streak = ++g_fail_streak[idx];
    pthread_mutex_unlock(&g_health_mu);
    if (streak >= 8)
        health_mark_unhealthy(idx, "8 stream beruntun tanpa data turun");
}
/* Layanan sesudah terowongan pertama siap (listener TCP lokal,
 * pompa datagram, stream relay, query pendamping): dimulai SEKALI
 * begitu terowongan pertama (yang mana pun) berhasil, TANPA
 * menunggu terowongan berikutnya yang dicoba berurutan — listener
 * yang telat membuat fase cek di Kotlin menunggu percobaan
 * terowongan kedua yang bisa makan waktu lama. Nilai di bawah
 * diisi main() sebelum percobaan terowongan pertama. */
static int g_services_started = 0;
static const char *g_listen_addr = NULL;
static int g_q_off = 1;                 /* bawaan MATI; -d menyalakan */
static char g_q_domain[DNSTT_DECOY_MAX_DOMAIN + 1] = {0};
static struct sockaddr_storage g_q_resolver;
static socklen_t g_q_resolver_len = 0;

/* Buka stream di terowongan mana pun yang masih hidup (round-robin).
 * Terowongan yang gagal dibuka ditandai mati. NULL bila semua mati. */
static dnstt_enet_stream *open_stream_any(int *out_idx) {
    if (out_idx) *out_idx = -1;
    if (!g_tunnels) return NULL;
    int n = dnstt_tunnels_count(g_tunnels);
    for (int attempt = 0; attempt < n; attempt++) {
        int idx = dnstt_tunnels_pick(g_tunnels);
        if (idx < 0) return NULL;   /* semua mati */
        dnstt_enet_session *enet = dnstt_tunnels_smux(g_tunnels, idx);
        /* enet NULL = terowongan itu belum selesai dicoba (listener
         * kini buka sesudah terowongan pertama, sisanya menyusul)
         * atau gagal — lewati TANPA menandai mati, supaya yang
         * belakangan berhasil tetap bisa dipakai. */
        if (!enet) continue;
        dnstt_enet_stream *st = dnstt_enet_open_stream(enet);
        if (st && out_idx) *out_idx = idx;
        if (st) return st;
        /* NULL juga berarti 64 channel penuh sesaat. Itu BUKAN
         * tunnel mati: menandainya mati permanen membunuh semua
         * TCP berikutnya sementara datagram tetap jalan
         * (lapangan 2026-12-16). Hanya tandai mati bila sesi
         * memang tidak terhubung. */
        if (!dnstt_enet_is_connected(enet))
            dnstt_tunnels_mark_dead(g_tunnels, idx);
        fputs(".\n", stderr);
    }
    return NULL;
}
/* conn_ctx dipakai dua thread (tcp->enet & enet->tcp); umur objek diatur
 * refcount: fd hanya ditutup & memori dibebaskan oleh pelepas terakhir.
 * (Bug lama: handle_conn membebaskan ctx sementara stream_to_tcp masih
 * memakainya — blok memori/fd terpakai ulang oleh koneksi berikutnya,
 * thread yatim lalu men-shutdown fd koneksi baru. Perbaikan Tahap 8.) */
struct conn_ctx { int fd; dnstt_enet_stream *st; atomic_int refs;
    int idx; atomic_llong down; atomic_int got_down;
    long long up; long long started_ms; };
static void ctx_release(struct conn_ctx *c) {
    if (atomic_fetch_sub(&c->refs, 1) == 1) { close(c->fd); free(c); }
}
static void *stream_to_tcp(void *arg) {
    struct conn_ctx *c = arg;
    uint8_t buf[16384];
    for (;;) {
        long n = dnstt_enet_read_some(c->st, buf, sizeof buf);
        if (n <= 0) break;
        atomic_fetch_add(&c->down, n);
        if (c->idx >= 0) atomic_fetch_add(&g_bytes_down[c->idx], n);
        if (!atomic_exchange(&c->got_down, 1)) health_success(c->idx);
        size_t off = 0;
        while (off < (size_t)n) { ssize_t w = write(c->fd, buf + off, (size_t)n - off); if (w <= 0) goto done; off += (size_t)w; }
    }
done:
    shutdown(c->fd, SHUT_WR);
    dnstt_enet_stream_release(c->st);
    ctx_release(c);
    return NULL;
}
static void *handle_conn(void *arg) {
    struct conn_ctx *c = arg;
    c->st = open_stream_any(&c->idx);
        atomic_init(&c->down, 0); atomic_init(&c->got_down, 0);
        c->up = 0; c->started_ms = now_ms();
    if (!c->st) { close(c->fd); free(c); return NULL; }
    dnstt_enet_stream_retain(c->st); /* milik stream_to_tcp */
    fputs(".\n", stderr);
    pthread_t t;
    pthread_create(&t, NULL, stream_to_tcp, c);
    pthread_detach(t);
    /* Unit 2 KB seperti server: writer tidak memegang 16 KB
     * all-or-nothing melawan brake global sesi. */
    uint8_t buf[2048];
    for (;;) {
        ssize_t n = read(c->fd, buf, sizeof buf);
        if (n <= 0) break;
        c->up += n;
        { int wr = dnstt_enet_write(c->st, buf, (size_t)n); if (c->up == n || n > 128 || wr != 0) { fprintf(stderr, "[naik] baca=%zd total=%lld enet_write=%d", n, c->up, wr); fputc(10, stderr); } if (wr != 0) break; }
    }
    /* Stream berakhir tanpa byte turun padahal ada kiriman dan
     * sudah menunggu >=4 dtk: bukti kegagalan kesehatan
     * terowongan (tiga beruntun = tidak sehat). */
    if (c->up > 0 && atomic_load(&c->down) == 0 &&
        now_ms() - c->started_ms >= 4000)
        health_failure(c->idx);
    dnstt_enet_close_stream(c->st);
    shutdown(c->fd, SHUT_RD);
    dnstt_enet_stream_release(c->st);
    ctx_release(c);
    return NULL;
}
/* Pompa datagram v2 (127.0.0.1:18081, jalur UDP murni) ada di
 * src/dgram_udp_io.c (dipindah dari sini supaya bisa dites langsung).
 * Perilaku sama; lihat komentar gantungan wake-pipe di sana. */
/* Buka stream relay di sesi terowongan hidup pertama, BERSAMAAN
 * dengan pompa datagram. Tahap 2 semua-UDP: semua port lewat
 * datagram murni, stream relay ini hanya jalur fallback (global
 * 443 + otomatis per-tujuan yang tidak membalas). Stream ini
 * HARUS stream pertama sesi itu (server mengintip magic di stream
 * pertama) — dipanggil sebelum listener TCP menerima koneksi apa
 * pun. Bila gagal, semua UDP tetap jalan lewat datagram, hanya
 * fallback yang tidak aktif. */
static void start_relay_stream(dnstt_session *sess, dnstt_enet_session *enet) {
    if (!sess) { fputs(".\n", stderr); return; }
    if (!enet) { fputs(".\n", stderr); return; }
    dnstt_enet_stream *st = dnstt_enet_open_stream(enet);
        if (!st) { fputs(".\n", stderr); return; }
    if (dnstt_enet_write(st, dnstt_udp_relay_magic, DNSTT_UDP_RELAY_MAGIC_LEN) != 0) {
        fputs(".\n", stderr);
        dnstt_enet_close_stream(st);
        dnstt_enet_stream_release(st);
        return;
    }
    if (dnstt_session_attach_relay_stream(sess, st) != 0) {
        fputs(".\n", stderr);
        dnstt_enet_close_stream(st);
        dnstt_enet_stream_release(st);
        return;
    }
    fputs(".\n", stderr);
}
/* Thread accept listener lokal: tiap koneksi TCP ditangani
 * handle_conn di thread sendiri (seperti loop accept lama di
 * main, kini di thread supaya main bisa lanjut mencoba
 * terowongan berikutnya). */
static int g_lfd = -1;
static void *accept_main(void *arg) {
    (void)arg;
    for (;;) {
        int cfd = accept(g_lfd, NULL, NULL);
        if (cfd < 0) continue;
        struct conn_ctx *c = malloc(sizeof *c);
        if (!c) { close(cfd); continue; }
        c->fd = cfd; c->st = NULL; atomic_init(&c->refs, 2);
        pthread_t t;
        if (pthread_create(&t, NULL, handle_conn, c) == 0) pthread_detach(t);
        else { close(cfd); free(c); }
    }
    return NULL;
}
/* Mulai layanan lokal sekali, sesudah terowongan pertama siap.
 * Urutan penting: pompa datagram + stream relay DULU (stream relay
 * harus stream pertama sesi itu), listener TCP TERAKHIR supaya
 * koneksi lokal tidak bisa mencuri stream pertama. Query
 * pendamping dimulai di sini juga, tapi burst pertamanya ditunda
 * di thread-nya sendiri (lihat dnstt_decoy.h) supaya tidak
 * berbarengan dengan fase cek Kotlin. Mengembalikan -1 hanya bila
 * listener gagal dibuka — pemanggil keluar proses supaya Kotlin
 * mencoba ulang, bukan jalan tanpa listener. */
/* Sambung ulang SATU terowongan yang tidak sehat / gagal awal, di
 * thread sendiri: sesi baru dibuat di transport yang sama dengan
 * mode+EDNS yang sama, dipasang menggantikan slotnya, sesi lama
 * dibebaskan (stream lamanya EOF, klien mencoba lagi dan masuk ke
 * terowongan sehat). Terowongan sehat lain tidak disentuh. Bila
 * slot ini pemilik layanan (pompa datagram + relay), relay dibuka
 * sebagai stream pertama sesi baru sebelum dipasang, pompa
 * dipindah sesudah sesi lama bebas. Gagal: tetap tidak sehat,
 * watchdog mencoba lagi dengan jeda. */
static void *reconnect_main(void *arg) {
    long idx = (long)arg;
    dnstt_tunnels_set_unhealthy(g_tunnels, (int)idx, 1);
    dnstt_session *ns = dnstt_session_new(g_tp[idx], g_domain, g_mtu);
    dnstt_enet_session *enet = NULL;
    if (ns) {
        dnstt_session_set_mode(ns, g_mode);
        if (g_edns_given) dnstt_session_set_edns(ns, g_edns_arg);
        enet = dnstt_session_connect_timeout(ns, g_psk, 30000);
    }
    if (!enet) {
        if (ns) dnstt_session_free(ns);
        pthread_mutex_lock(&g_health_mu);
        g_reconnecting[idx] = 0;
        g_last_reconnect_ms[idx] = now_ms();
        pthread_mutex_unlock(&g_health_mu);
        fprintf(stderr, "tunnel %ld reconnect gagal, dicoba lagi nanti\n", idx);
        return NULL;
    }
    if ((int)idx == g_services_idx) start_relay_stream(ns, enet);
    dnstt_session *old = g_sess[idx];
    g_sess[idx] = ns;
    dnstt_tunnels_set(g_tunnels, (int)idx, enet);
    pthread_mutex_lock(&g_health_mu);
    g_reconnecting[idx] = 0;
    g_fail_streak[idx] = 0;
    g_unhealthy_since[idx] = 0;
    g_last_reconnect_ms[idx] = now_ms();
    pthread_mutex_unlock(&g_health_mu);
    (void)old; /* sesi lama tetap hidup: stream pengguna lama tidak dibuang */
    if (!old && (int)idx == g_services_idx) start_dgram_pump(ns);
    fprintf(stderr, "tunnel %ld reconnect berhasil\n", idx);
    return NULL;
}
static void spawn_reconnect(int idx) {
    pthread_mutex_lock(&g_health_mu);
    for (int j = 0; j < DNSTT_TUNNELS_MAX; j++) if (g_reconnecting[j]) { pthread_mutex_unlock(&g_health_mu); return; }
    g_reconnecting[idx] = 1; g_reconnect_tries[idx]++;
    pthread_mutex_unlock(&g_health_mu);
    pthread_t th;
    if (pthread_create(&th, NULL, reconnect_main, (void *)(long)idx) == 0)
        pthread_detach(th);
    else {
        pthread_mutex_lock(&g_health_mu);
        g_reconnecting[idx] = 0;
        pthread_mutex_unlock(&g_health_mu);
    }
}
/* Watchdog 1 dtk: bukti macet (unacked>0, retrans naik, byte turun
 * diam >=8 dtk) menandai tidak sehat; yang tidak sehat / mati /
 * belum pernah tersambung disambung ulang dengan jeda >=15 dtk
 * antarpercobaan, tanpa reconnect total. */
static void *watchdog_main(void *arg) {
    (void)arg;
    long long start = now_ms();
    long long stuck_since[DNSTT_TUNNELS_MAX] = {0};
    long long prev_down[DNSTT_TUNNELS_MAX] = {0};
    uint32_t retrans_at_stuck[DNSTT_TUNNELS_MAX] = {0};
    for (;;) {
        sleep(1);
        long long now = now_ms();
        for (int idx = 0; idx < g_ntunnels; idx++) {
            dnstt_enet_session *enet = dnstt_tunnels_smux(g_tunnels, idx);
            int reconnecting; long long last_rec, unhealthy_since;
            pthread_mutex_lock(&g_health_mu);
            reconnecting = g_reconnecting[idx];
            last_rec = g_last_reconnect_ms[idx];
            unhealthy_since = g_unhealthy_since[idx];
            pthread_mutex_unlock(&g_health_mu);
            if (!enet) {
                if (now - start > 20000 && !reconnecting &&
                    now - last_rec > 20000)
                    spawn_reconnect(idx);
                continue;
            }
            if (!dnstt_enet_is_connected(enet))
                health_mark_unhealthy(idx, "sesi enet putus");
            int unacked = 0, queued = 0; uint32_t retrans = 0;
            dnstt_enet_stats(enet, &unacked, &retrans, &queued);
            long long down = atomic_load(&g_bytes_down[idx]);
            if (unacked <= 0 || down != prev_down[idx]) {
                stuck_since[idx] = 0;
                prev_down[idx] = down;
            } else if (!stuck_since[idx]) {
                stuck_since[idx] = now;
                retrans_at_stuck[idx] = retrans;
            } else if (now - stuck_since[idx] >= 30000 &&
                       retrans - retrans_at_stuck[idx] >= 3) {
                health_mark_unhealthy(idx, "unacked macet, retrans naik, tidak ada data turun 30 dtk");
                stuck_since[idx] = 0;
            }
            if (dnstt_tunnels_is_unhealthy(g_tunnels, idx) &&
                !reconnecting && now - last_rec >= 60000LL * (1 << (g_reconnect_tries[idx] > 2 ? 2 : g_reconnect_tries[idx])) &&
                (!unhealthy_since || now - unhealthy_since >= 30000))
                spawn_reconnect(idx);
        }
    }
    return NULL;
}
static int start_services_once(dnstt_session *sess, dnstt_enet_session *enet) {
    if (g_services_started) return 0;
    g_services_started = 1;
    if (!g_q_off && g_q_domain[0] && g_q_resolver_len > 0) {
        dnstt_decoy_cfg qcfg;
        memset(&qcfg, 0, sizeof qcfg);
        memcpy(&qcfg.resolver, &g_q_resolver, sizeof qcfg.resolver);
        qcfg.resolver_len = g_q_resolver_len;
        snprintf(qcfg.domain, sizeof qcfg.domain, "%s", g_q_domain);
        (void)dnstt_decoy_start(&qcfg);
    }
    start_dgram_pump(sess);
    start_relay_stream(sess, enet);
    char host[256], port[32];
    const char *colon = g_listen_addr ? strrchr(g_listen_addr, ':') : NULL;
    if (!colon) { fputs(".\n", stderr); return -1; }
    snprintf(host, sizeof host, "%.*s", (int)(colon - g_listen_addr), g_listen_addr);
    snprintf(port, sizeof port, "%s", colon + 1);
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM; hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(host[0] ? host : NULL, port, &hints, &res) != 0 || !res) { fputs(".\n", stderr); return -1; }
    g_lfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    int one = 1; setsockopt(g_lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (g_lfd < 0 || bind(g_lfd, res->ai_addr, res->ai_addrlen) != 0 || listen(g_lfd, 16) != 0) {
        fputs(".\n", stderr);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    pthread_t t;
    if (pthread_create(&t, NULL, accept_main, NULL) != 0) { fputs(".\n", stderr); return -1; }
    pthread_detach(t);
    return 0;
}
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;   /* versi lama menerima 'g'..'z' sebagai nilai >= 16 */
}
/* PSK harus tepat 2*n karakter hex. File boleh punya whitespace
 * di tepi; argumen -psk tidak. Kelebihan karakter ditolak,
 * bukan diam-diam diabaikan. */
static int unhex(const char *s, uint8_t *out, size_t n, int allow_ws) {
    if (!s) return -1;
    if (allow_ws) while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    if (strlen(s) < 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = hexval(s[2*i]), lo = hexval(s[2*i+1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)(hi * 16 + lo);
    }
    const char *tail = s + 2 * n;
    if (allow_ws) while (*tail == ' ' || *tail == '\t' || *tail == '\r' || *tail == '\n') tail++;
    return *tail == 0 ? 0 : -1;
}
static void usage(const char *prog) {
    (void)prog;
    fprintf(stderr, "embengdns :: %s\n", embengdns_signature);
}
/* ---------- auto-trial tipe record (ala Tomato Tunnel) ---------- */
/* Urutan trial baku (Tier 1, 2026-12-17): HTTPS -> SVCB ->
 * CERT -> DNSKEY -> NULL -> OPENPGPKEY -> TXT -> NAPTR -> MX ->
 * SRV -> PTR -> AAAA -> CAA -> URI -> SPF. NULL/CERT/SVCB ditambahkan atas perintah Daniel
 * 2026-12-16; kapasitas worst-qname @1232 NULL 938, CERT 933,
 * HTTPS/SVCB 931. Lapangan Ilped: NULL/HTTPS/SVCB lolos, CERT
 * timeout (karena itu CERT sesudah SVCB); by.U membuang semuanya
 * (harga terburuk +49 detik sebelum NAPTR, dipangkas ingatan mode).
 * NAPTR/MX/SRV/PTR/AAAA dinaikkan ke depan NULL/CAA/URI:
 * lapangan by.U 2026-12-15/16 hanya meloloskan A/AAAA/CNAME/MX/
 * SRV/NAPTR/PTR, jadi urutan lama membakar 3x7 detik di tipe
 * yang pasti dibuang sebelum sampai NAPTR. AAAA kini ikut trial
 * (posisi sesudah PTR): kapasitas 585 B @EDNS1400 jauh di atas
 * A (207 B) dan by.U terbukti menyambung lewat AAAA; harga
 * terburuk +7 detik di operator yang tidak meloloskannya.
 * A TIDAK PERNAH ikut trial/ingatan: kapasitasnya terkecil dan
 * sesi mode=a lapangan 2026-12-16 (29 sesi, 19 handshake gagal)
 * membakar penalty box resolver. SPF tetap di belakang: ada
 * operator yang hanya meloloskan SPF+CAA. */
#define TRIAL_MS 7000    /* batas waktu tiap tipe */
#define MANUAL_MS 60000  /* batas waktu mode manual (diperpanjang 30 -> 60 detik: jalur loss butuh waktu lebih untuk menyelesaikan round-trip handshake ENet) */
static const dnstt_mode TRIAL_ORDER[] = {
    DNSTT_MODE_HTTPS, DNSTT_MODE_SVCB, DNSTT_MODE_CERT,
    DNSTT_MODE_DNSKEY, DNSTT_MODE_NULL, DNSTT_MODE_OPENPGPKEY,
    DNSTT_MODE_TXT, DNSTT_MODE_NAPTR, DNSTT_MODE_MX, DNSTT_MODE_SRV, DNSTT_MODE_PTR,
    DNSTT_MODE_AAAA,
    DNSTT_MODE_CAA, DNSTT_MODE_URI,
    DNSTT_MODE_SPF,
};
/* Jalur file ingatan mode: -r, lalu $HOME/.embengdns_last_mode.
 * NULL bila tidak ada (mode tidak diingat). */
static const char *remember_path(const char *flag) {
    if (flag) return flag;
    const char *home = getenv("HOME");
    if (!home || !*home) return NULL;
    static char buf[1024];
    snprintf(buf, sizeof buf, "%s/.embengdns_last_mode", home);
    return buf;
}
static int read_remembered(const char *path, dnstt_mode *out) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[64] = {0};
    int ok = -1;
    if (fgets(line, sizeof line, f)) {
        size_t n = strlen(line);
        while (n && (line[n-1] == '\n' || line[n-1] == '\r' || line[n-1] == ' ')) line[--n] = 0;
        if (dnstt_mode_parse(line, out) == 0) ok = 0;
    }
    fclose(f);
    return ok;
}
static void write_remembered(const char *path, dnstt_mode mode) {
    FILE *f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "%s\n", dnstt_mode_name(mode));
    fclose(f);
}
int main(int argc, char **argv) {
    /* write() ke socket TCP yang peer-nya sudah putus memicu SIGPIPE yang
     * membunuh seluruh proses; abaikan supaya write cukup gagal EPIPE. */
    signal(SIGPIPE, SIG_IGN);
    const char *udp_addr = NULL, *psk_hex = NULL, *psk_file = NULL, *mode_str = NULL;
    const char *remember_file = NULL;
    int edns_arg = DNSTT_EDNS_DEFAULT;  /* kecepatan v1: default 4096 */
    int edns_given = 0;                 /* 1 = user eksplisit memberi -e */
    int ntunnels = DNSTT_TUNNELS_DEFAULT; /* kecepatan v1: default 2 */
    int usocks_arg = 1;                 /* R6: bawaan 1 = perilaku lama (satu port UDP per terowongan) */
    /* Query pendamping berkala: bawaan MATI. Hanya -d <domain>
     * yang menyalakannya; -x diterima sebagai mati eksplisit.
     * Tanpa flag apa pun tidak ada query pendamping. */
    char q_domain[DNSTT_DECOY_MAX_DOMAIN + 1] = {0};
    int q_off = 1;
    const char *pos[2] = {0, 0}; int npos = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-udp") && i + 1 < argc) udp_addr = argv[++i];
        else if (!strcmp(argv[i], "-psk") && i + 1 < argc) psk_hex = argv[++i];
        else if (!strcmp(argv[i], "-psk-file") && i + 1 < argc) psk_file = argv[++i];
        else if (!strcmp(argv[i], "-mode") && i + 1 < argc) mode_str = argv[++i];
        else if (!strcmp(argv[i], "-r") && i + 1 < argc) remember_file = argv[++i];
        else if (!strcmp(argv[i], "-e") && i + 1 < argc) {
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || *end || v < DNSTT_EDNS_MIN || v > DNSTT_EDNS_MAX) {
                fputs(".\n", stderr);
                return 2;
            }
            edns_arg = (int)v;
            edns_given = 1;
        }
        else if (!strcmp(argv[i], "-t") && i + 1 < argc) {
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || *end || v < 1 || v > DNSTT_TUNNELS_MAX) {
                fputs(".\n", stderr);
                return 2;
            }
            ntunnels = (int)v;
        }
        else if (!strcmp(argv[i], "-s") && i + 1 < argc) {
            /* R6: hanya 1, 2, atau 4 yang valid (bukan rentang) —
             * nilai lain ditolak keras supaya mesin tidak jalan
             * dengan setelan yang tidak diuji; gerbang Kotlin
             * (effectiveUsocks) memastikan hanya 1/2/4 yang sampai. */
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || *end || (v != 1 && v != 2 && v != 4)) {
                fputs(".\n", stderr);
                return 2;
            }
            usocks_arg = (int)v;
        }
        else if (!strcmp(argv[i], "-w") && i + 1 < argc) {
            /* Pengali plafon pacer: hanya 1, 2, atau 4 yang valid
             * (bukan rentang) — pola sama dengan -s; nilai lain
             * ditolak keras supaya mesin tidak jalan dengan setelan
             * yang tidak diuji. 1 = bawaan (tanpa flag sama persis).
             * Global proses: berlaku kedua terowongan, dan dipasang
             * di sini, sebelum sesi mana pun dibuat. Angka jendela
             * sebenarnya tidak ditulis ke log/usage. */
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || *end || (v != 1 && v != 2 && v != 4) ||
                dnstt_enet_set_pace_mult((int)v) != 0) {
                fputs(".\n", stderr);
                return 2;
            }
        }
        else if (!strcmp(argv[i], "-d") && i + 1 < argc) {
            snprintf(q_domain, sizeof q_domain, "%s", argv[++i]);
            q_off = 0;
        }
        else if (!strcmp(argv[i], "-x")) q_off = 1;
        else if (argv[i][0] == '-') { usage(argv[0]); return 2; }
        else if (npos < 2) pos[npos++] = argv[i];
        else { usage(argv[0]); return 2; }
    }
    if (!udp_addr || npos != 2 || (!psk_hex && !psk_file)) { usage(argv[0]); return 2; }
    uint8_t psk[32];
    if (psk_file) {
        FILE *f = fopen(psk_file, "r");
        if (!f) { fputs(".\n", stderr); return 1; }
        char hex[129] = {0};
        size_t r = fread(hex, 1, sizeof hex - 1, f); fclose(f);
        (void)r;
        if (unhex(hex, psk, 32, 1) != 0) { fputs(".\n", stderr); return 1; }
    } else if (unhex(psk_hex, psk, 32, 0) != 0) {
        fputs(".\n", stderr); return 1;
    }
    /* N soket UDP per terowongan (R6: -s 1/2/4, bawaan 1) —
     * tiap soket punya source port sendiri, jadi balasan resolver
     * dirutekan kernel ke soket yang benar; tanpa connect(), balasan
     * dari IP mana pun diterima). */
    struct udp_ctx uctx[DNSTT_TUNNELS_MAX];
    dnstt_dns_transport tp[DNSTT_TUNNELS_MAX];
    for (int i = 0; i < ntunnels; i++) {
        if (resolve_udp(udp_addr, &uctx[i], usocks_arg) != 0) {
            fputs(".\n", stderr);
            return 1;
        }
        tp[i].ctx = &uctx[i];
        tp[i].send_wire = udp_send;
        tp[i].recv_wire = udp_recv;
    }
    /* Siapkan nilai layanan lokal (dipakai start_services_once
     * begitu terowongan pertama siap). Resolver semua terowongan
     * sama, jadi alamat terowongan pertama cukup. */
    g_listen_addr = pos[1];
    g_q_off = q_off;
    snprintf(g_q_domain, sizeof g_q_domain, "%s", q_domain);
    memcpy(&g_q_resolver, &uctx[0].resolver, sizeof g_q_resolver);
    g_q_resolver_len = uctx[0].resolver_len;
    dnstt_mode mode = DNSTT_MODE_AUTO;
    if (mode_str && dnstt_mode_parse(mode_str, &mode) != 0) {
        fputs(".\n", stderr); return 2;
    }
    dnstt_enet_set_tunnel_count(ntunnels);
    g_tunnels = dnstt_tunnels_new(ntunnels);
    /* Parameter reconnect per terowongan untuk watchdog: tp[]/uctx[]
     * hidup selama proses (main tidak pernah return). */
    g_ntunnels = ntunnels;
    snprintf(g_domain, sizeof g_domain, "%s", pos[0]);
    memcpy(g_psk, psk, sizeof g_psk);
    g_edns_given = edns_given; g_edns_arg = edns_arg;
    for (int i = 0; i < ntunnels; i++) g_tp[i] = &tp[i];
    if (!g_tunnels) { fputs(".\n", stderr); return 1; }
    /* Sesi hidup selama proses (main tidak pernah return). */
    dnstt_session *sess[DNSTT_TUNNELS_MAX] = {0};
    int nup = 0;   /* terowongan yang berhasil konek */
    /* Paksa EDNS yang diminta user (bila -e diberikan). Jangan
     * naikkan lagi bila sesi sudah fallback sendiri ke 1400. */
    if (mode == DNSTT_MODE_AUTO) {
        /* Auto-trial: coba tipe record berurutan sampai handshake selesai.
         * Tipe yang pernah berhasil dicoba dulu. */
        const char *rpath = remember_path(remember_file);
        dnstt_mode order[16]; int norder = 0;  /* trial 8 + mode ingatan di luar trial */
        dnstt_mode rem = DNSTT_MODE_AUTO; int have_rem = 0;
        if (rpath && read_remembered(rpath, &rem) == 0 &&
            /* Ingatan mode kecil (A 207 B @EDNS1400, NS/dll di
             * bawah AAAA 585 B) TIDAK dihormati: file ingatan lama
             * bisa berisi "a" dan dulu dicoba PERTAMA tiap auto
             * connect — sesi mode=a lapangan 2026-12-16 membakar
             * penalty box resolver dan handshake-nya gagal 19x.
             * Mode manual tetap bebas memilih A; yang dilarang
             * hanya auto mengutamakannya. */
            dnstt_server_mode_capacity(rem, 1400) >=
                dnstt_server_mode_capacity(DNSTT_MODE_AAAA, 1400)) {
            have_rem = 1;
            fputs(".\n", stderr);
            order[norder++] = rem;
        }
        for (size_t i = 0; i < sizeof TRIAL_ORDER / sizeof *TRIAL_ORDER; i++)
            if (!have_rem || TRIAL_ORDER[i] != rem) order[norder++] = TRIAL_ORDER[i];
        int stopped = 0; dnstt_mode won;
        dnstt_enet_session *smux0 = NULL;
        fputs(".\n", stderr);
        sess[0] = dnstt_session_connect_auto(&tp[0], pos[0], psk, order, norder, TRIAL_MS, &won, &smux0, &stopped);
        if (!sess[0]) {
            if (stopped) fputs(".\n", stderr);
            else fputs(".\n", stderr);
            return 1;
        }
        fputs(".\n", stderr);
        if (rpath) write_remembered(rpath, won);
        if (edns_given && edns_arg <= dnstt_session_edns(sess[0]))
            dnstt_session_set_edns(sess[0], edns_arg);
        dnstt_tunnels_set(g_tunnels, 0, smux0);
        g_mode = won; g_mtu = -1; g_sess[0] = sess[0]; g_services_idx = 0;
        nup = 1;
        /* Listener + pompa + relay sekarang juga — jangan tunggu
         * terowongan 2..N yang dicoba berurutan di bawah. */
        if (start_services_once(sess[0], smux0) != 0) return 1;
        /* Terowongan 2..N: mode yang sama, tanpa trial ulang. Gagal
         * satu tidak menggagalkan yang lain. */
        for (int i = 1; i < ntunnels; i++) {
            sess[i] = dnstt_session_new(&tp[i], pos[0], -1);
            if (!sess[i]) { fputs(".\n", stderr); continue; }
            dnstt_session_set_mode(sess[i], won);
            if (edns_given) dnstt_session_set_edns(sess[i], edns_arg);
            dnstt_enet_session *sm = dnstt_session_connect_timeout(sess[i], psk, MANUAL_MS);
            if (!sm) {
                fputs(".\n", stderr);
                dnstt_session_free(sess[i]); sess[i] = NULL; continue;
            }
            dnstt_tunnels_set(g_tunnels, i, sm); g_sess[i] = sess[i];
            nup++;
        }
    } else {
        /* Mode manual: semua terowongan memakai mode yang diminta.
         * Query A/AAAA (MTU 132, R4) — jawaban untuk query panjang
         * bisa hilang di DNS operator XL. */
        int mtu = dnstt_mode_is_addr(mode) ? 132 : -1;
        g_mode = mode; g_mtu = mtu;
        for (int i = 0; i < ntunnels; i++) {
            sess[i] = dnstt_session_new(&tp[i], pos[0], mtu);
            if (!sess[i]) { fputs(".\n", stderr); continue; }
            dnstt_session_set_mode(sess[i], mode);
            if (edns_given) dnstt_session_set_edns(sess[i], edns_arg);
            if (i == 0) fputs(".\n", stderr);
            dnstt_enet_session *sm = dnstt_session_connect_timeout(sess[i], psk, MANUAL_MS);
            if (!sm) {
                if (dnstt_session_got_response(sess[i]))
                    fputs(".\n", stderr);
                else
                    fputs(".\n", stderr);
                dnstt_session_free(sess[i]); sess[i] = NULL; continue;
            }
            dnstt_tunnels_set(g_tunnels, i, sm); g_sess[i] = sess[i];
            nup++;
            /* Terowongan pertama yang berhasil langsung membuka
             * listener + pompa + relay; terowongan berikutnya
             * menyusul tanpa menahan fase cek Kotlin. */
            if (nup == 1) { g_services_idx = i;
                if (start_services_once(sess[i], sm) != 0) return 1; }
        }
        if (nup == 0) {
            fputs(".\n", stderr);
            return 1;
        }
    }
    /* sess[] tetap dipegang main (tidak pernah return) supaya sesi +
     * thread recv/poll-nya hidup selama proses; enet-nya di g_tunnels.
     * Listener/pompa/relay/pendamping sudah dimulai oleh
     * start_services_once sesudah terowongan pertama siap. */
    (void)sess;
    if (!g_services_started) { fputs(".\n", stderr); return 1; }
    fputs(".\n", stderr);
    { pthread_t wth;
      if (pthread_create(&wth, NULL, watchdog_main, NULL) == 0)
          pthread_detach(wth); }
    for (;;) sleep(3600);
    return 0;
}
