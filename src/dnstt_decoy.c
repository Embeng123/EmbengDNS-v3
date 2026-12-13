#define _DEFAULT_SOURCE
#include "dnstt_decoy.h"
#include "dnstt_dns.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>
#include <arpa/inet.h>

/* Validasi domain: tidak kosong, <= 253, tanpa titik di awal/akhir,
 * tanpa spasi. Cukup cegah string aneh dari argumen masuk ke wire. */
static int domain_ok(const char *d) {
    if (!d || !*d) return 0;
    size_t n = strlen(d);
    if (n > DNSTT_DECOY_MAX_DOMAIN) return 0;
    if (d[0] == '.' || d[n - 1] == '.') return 0;
    for (size_t i = 0; i < n; i++) {
        char c = d[i];
        if (c <= ' ' || c == '/' || c == ':') return 0;
    }
    return 1;
}

int dnstt_decoy_qname(const char *domain, unsigned long idx, char *out, size_t out_cap) {
    if (!domain_ok(domain) || !out || out_cap == 0) return -1;
    if ((idx % 4) == 0) {
        if (strlen(domain) + 1 > out_cap) return -1;
        strcpy(out, domain);
    } else {
        if (4 + strlen(domain) + 1 > out_cap) return -1;
        /* Awalan disusun per karakter, bukan string literal. */
        out[0] = 'w'; out[1] = 'w'; out[2] = 'w'; out[3] = '.';
        strcpy(out + 4, domain);
    }
    return 0;
}

/* Kuras balasan yang sudah datang supaya tidak menumpuk di buffer
 * soket. Isi balasan tidak dipakai. */
static void drain_replies(int fd, int wait_ms) {
    uint8_t buf[2048];
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, wait_ms) <= 0) break;
        if (recvfrom(fd, buf, sizeof buf, 0, NULL, NULL) < 0) break;
        wait_ms = 0;   /* sesudah yang pertama, jangan tunggu lagi */
    }
}

static void *decoy_thread(void *arg) {
    dnstt_decoy_cfg *cfg = arg;
    int burst = cfg->burst > 0 ? cfg->burst : DNSTT_DECOY_BURST;
    int interval = cfg->interval_s > 0 ? cfg->interval_s : DNSTT_DECOY_INTERVAL_S;
    int start_delay = cfg->start_delay_s > 0 ? cfg->start_delay_s
                    : cfg->start_delay_s < 0 ? 0 : DNSTT_DECOY_START_DELAY_S;
    char domain[DNSTT_DECOY_MAX_DOMAIN + 1];
    strcpy(domain, cfg->domain);
    struct sockaddr_storage resolver;
    socklen_t resolver_len = cfg->resolver_len;
    memcpy(&resolver, &cfg->resolver, sizeof resolver);
    free(cfg);

    /* Soket UDP sendiri, TANPA connect() — balasan resolver operator
     * bisa datang dari IP lain; soket connect() akan membuangnya. */
    sa_family_t fam = ((struct sockaddr *)&resolver)->sa_family;
    int fd = socket(fam, SOCK_DGRAM, 0);
    if (fd < 0) return NULL;   /* diam: jalur data tidak terganggu */
    int rcvbuf = 64 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);

    /* Burst pertama ditunda (lihat DNSTT_DECOY_START_DELAY_S):
     * jangan berebut resolver dengan fase cek sesudah konek. */
    if (start_delay > 0) sleep((unsigned)start_delay);
    uint16_t id = (uint16_t)(time(NULL) ^ (getpid() << 8) ^ 0xBEEF);
    unsigned long sent = 0;
    uint8_t wire[512];
    char qname[DNSTT_DECOY_MAX_DOMAIN + 8];

    for (;;) {
        if (dnstt_decoy_qname(domain, sent, qname, sizeof qname) == 0) {
            int wlen = dnstt_build_query_wire_typed(id++, qname, 1, wire, sizeof wire);
            if (wlen > 0 &&
                sendto(fd, wire, (size_t)wlen, 0,
                       (struct sockaddr *)&resolver, resolver_len) == wlen)
                sent++;
        }
        drain_replies(fd, 400);
        /* Burst awal rapat (jeda 200 ms), sesudahnya 1 query tiap
         * interval. Sama seperti v1. */
        if (sent < (unsigned long)burst)
            usleep(200 * 1000);
        else
            sleep((unsigned)interval);
    }
}

int dnstt_decoy_start(const dnstt_decoy_cfg *cfg) {
    if (!cfg || cfg->resolver_len == 0 || !domain_ok(cfg->domain)) return -1;
    dnstt_decoy_cfg *copy = malloc(sizeof *copy);
    if (!copy) return -1;
    *copy = *cfg;
    pthread_t t;
    if (pthread_create(&t, NULL, decoy_thread, copy) != 0) {
        free(copy);
        return -1;
    }
    pthread_detach(t);
    return 0;
}
