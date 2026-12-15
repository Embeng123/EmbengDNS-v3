#define _POSIX_C_SOURCE 200809L
/* Pengganti unix.c ENet 1.3.18 (MIT): semua fungsi socket ENet
 * diarahkan ke antrean paket dalam proses. TIDAK ada UDP asli di
 * sini — paket ENet dibungkus query DNS oleh pemilik host.
 * Fungsi waktu/alamat meniru unix.c asli. */
#include <enet/enet.h>
#include "enet_vsock.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>

typedef struct pkt_node { uint8_t *data; size_t len; struct pkt_node *next; } pkt_node;
typedef struct vsock {
    int id;
    embeng_vsock_send_fn send_fn;
    void *user;
    pkt_node *head, *tail;
    int count;
    struct vsock *next;
} vsock;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static vsock *g_list;
static int g_next_id = 10000;
#define VSOCK_QUEUE_MAX 4096

static vsock *find_locked(int id) {
    for (vsock *v = g_list; v; v = v->next) if (v->id == id) return v;
    return NULL;
}
int embeng_vsock_attach(int sock, embeng_vsock_send_fn send_fn, void *user) {
    pthread_mutex_lock(&g_mu);
    vsock *v = find_locked(sock);
    if (v) { v->send_fn = send_fn; v->user = user; }
    pthread_mutex_unlock(&g_mu);
    return v ? 0 : -1;
}
int embeng_vsock_inject(int sock, const uint8_t *pkt, size_t len) {
    pkt_node *n = malloc(sizeof *n);
    if (!n) return -1;
    n->data = malloc(len ? len : 1);
    if (!n->data) { free(n); return -1; }
    memcpy(n->data, pkt, len); n->len = len; n->next = NULL;
    pthread_mutex_lock(&g_mu);
    vsock *v = find_locked(sock);
    if (!v || v->count >= VSOCK_QUEUE_MAX) {
        pthread_mutex_unlock(&g_mu);
        free(n->data); free(n);
        return -1;
    }
    if (v->tail) v->tail->next = n; else v->head = n;
    v->tail = n; v->count++;
    pthread_mutex_unlock(&g_mu);
    return 0;
}

/* ----- waktu (unix.c asli) ----- */
static enet_uint32 timeBase = 0;
int enet_initialize(void) { return 0; }
void enet_deinitialize(void) {}
enet_uint32 enet_host_random_seed(void) { return (enet_uint32)time(NULL) ^ (enet_uint32)(uintptr_t)&g_list; }
static enet_uint32 raw_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (enet_uint32)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}
enet_uint32 enet_time_get(void) { return raw_ms() - timeBase; }
void enet_time_set(enet_uint32 newTimeBase) { timeBase = raw_ms() - newTimeBase; }

/* ----- alamat (cukup untuk alamat palsu kita) ----- */
int enet_address_set_host_ip(ENetAddress *address, const char *name) {
    struct in_addr a;
    if (inet_pton(AF_INET, name, &a) != 1) return -1;
    address->host = a.s_addr;
    return 0;
}
int enet_address_set_host(ENetAddress *address, const char *name) {
    return enet_address_set_host_ip(address, name);
}
int enet_address_get_host_ip(const ENetAddress *address, char *name, size_t nameLength) {
    struct in_addr a; a.s_addr = address->host;
    return inet_ntop(AF_INET, &a, name, (socklen_t)nameLength) ? 0 : -1;
}
int enet_address_get_host(const ENetAddress *address, char *name, size_t nameLength) {
    return enet_address_get_host_ip(address, name, nameLength);
}

/* ----- socket virtual ----- */
ENetSocket enet_socket_create(ENetSocketType type) {
    (void)type;
    vsock *v = calloc(1, sizeof *v);
    if (!v) return ENET_SOCKET_NULL;
    pthread_mutex_lock(&g_mu);
    v->id = g_next_id++;
    v->next = g_list; g_list = v;
    pthread_mutex_unlock(&g_mu);
    return v->id;
}
int enet_socket_bind(ENetSocket socket, const ENetAddress *address) {
    (void)address;
    pthread_mutex_lock(&g_mu);
    int ok = find_locked(socket) != NULL;
    pthread_mutex_unlock(&g_mu);
    return ok ? 0 : -1;
}
int enet_socket_get_address(ENetSocket socket, ENetAddress *address) {
    (void)socket;
    address->host = EMBENG_VSOCK_PEER_HOST;
    address->port = EMBENG_VSOCK_PEER_PORT;
    return 0;
}
int enet_socket_listen(ENetSocket socket, int backlog) { (void)socket; (void)backlog; return 0; }
ENetSocket enet_socket_accept(ENetSocket socket, ENetAddress *address) {
    (void)socket; (void)address; return ENET_SOCKET_NULL;
}
int enet_socket_connect(ENetSocket socket, const ENetAddress *address) {
    (void)socket; (void)address; return 0;
}
int enet_socket_set_option(ENetSocket socket, ENetSocketOption option, int value) {
    (void)socket; (void)option; (void)value; return 0;
}
int enet_socket_get_option(ENetSocket socket, ENetSocketOption option, int *value) {
    (void)socket; (void)option; *value = 0; return 0;
}
int enet_socket_shutdown(ENetSocket socket, ENetSocketShutdown how) {
    (void)socket; (void)how; return 0;
}
void enet_socket_destroy(ENetSocket socket) {
    pthread_mutex_lock(&g_mu);
    vsock **pp = &g_list;
    while (*pp && (*pp)->id != socket) pp = &(*pp)->next;
    vsock *v = *pp;
    if (v) *pp = v->next;
    pthread_mutex_unlock(&g_mu);
    if (!v) return;
    pkt_node *n = v->head;
    while (n) { pkt_node *nx = n->next; free(n->data); free(n); n = nx; }
    free(v);
}
int enet_socket_send(ENetSocket socket, const ENetAddress *address,
                     const ENetBuffer *buffers, size_t bufferCount) {
    (void)address;
    size_t total = 0;
    for (size_t i = 0; i < bufferCount; i++) total += buffers[i].dataLength;
    uint8_t *buf = malloc(total ? total : 1);
    if (!buf) return -1;
    size_t off = 0;
    for (size_t i = 0; i < bufferCount; i++) {
        memcpy(buf + off, buffers[i].data, buffers[i].dataLength);
        off += buffers[i].dataLength;
    }
    pthread_mutex_lock(&g_mu);
    vsock *v = find_locked(socket);
    embeng_vsock_send_fn fn = v ? v->send_fn : NULL;
    void *user = v ? v->user : NULL;
    pthread_mutex_unlock(&g_mu);
    int rc = fn ? fn(user, buf, total) : -1;
    free(buf);
    /* Pemilik menolak (pacer/antrean penuh/query gagal) = paket
     * hilang di kabel: ENet menganggap terkirim dan akan retransmit
     * reliable sendiri. Return total supaya tidak error fatal. */
    (void)rc;
    return (int)total;
}
int enet_socket_receive(ENetSocket socket, ENetAddress *address,
                        ENetBuffer *buffers, size_t bufferCount) {
    pthread_mutex_lock(&g_mu);
    vsock *v = find_locked(socket);
    pkt_node *n = v ? v->head : NULL;
    if (n) {
        v->head = n->next;
        if (!v->head) v->tail = NULL;
        v->count--;
    }
    pthread_mutex_unlock(&g_mu);
    if (!n) return 0; /* would-block */
    size_t cap = 0;
    for (size_t i = 0; i < bufferCount; i++) cap += buffers[i].dataLength;
    if (n->len > cap) { free(n->data); free(n); return -2; }
    size_t off = 0;
    for (size_t i = 0; i < bufferCount && off < n->len; i++) {
        size_t take = buffers[i].dataLength;
        if (take > n->len - off) take = n->len - off;
        memcpy(buffers[i].data, n->data + off, take);
        off += take;
    }
    if (address) {
        address->host = EMBENG_VSOCK_PEER_HOST;
        address->port = EMBENG_VSOCK_PEER_PORT;
    }
    int len = (int)n->len;
    free(n->data); free(n);
    return len;
}
int enet_socket_wait(ENetSocket socket, enet_uint32 *condition, enet_uint32 timeout) {
    enet_uint32 want = *condition;
    uint32_t waited = 0;
    for (;;) {
        pthread_mutex_lock(&g_mu);
        vsock *v = find_locked(socket);
        int ready = v && v->head != NULL;
        pthread_mutex_unlock(&g_mu);
        *condition = ENET_SOCKET_WAIT_NONE;
        if (ready && (want & ENET_SOCKET_WAIT_RECEIVE)) *condition |= ENET_SOCKET_WAIT_RECEIVE;
        if (want & ENET_SOCKET_WAIT_SEND) *condition |= ENET_SOCKET_WAIT_SEND;
        if (*condition != ENET_SOCKET_WAIT_NONE) return 0;
        if (waited >= timeout) return 0;
        struct timespec ts = { 0, 2 * 1000 * 1000 };
        nanosleep(&ts, NULL);
        waited += 2;
    }
}
int enet_socketset_select(ENetSocket maxSocket, ENetSocketSet *readSet,
                          ENetSocketSet *writeSet, enet_uint32 timeout) {
    (void)maxSocket; (void)readSet; (void)writeSet;
    struct timespec ts = { (time_t)(timeout / 1000), (long)(timeout % 1000) * 1000000L };
    nanosleep(&ts, NULL);
    return 0;
}
