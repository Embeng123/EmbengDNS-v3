#include "dnstt_tunnels.h"
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

struct dnstt_tunnels {
    int n;
    dnstt_enet_session *enet[DNSTT_TUNNELS_MAX];
    atomic_int dead[DNSTT_TUNNELS_MAX];
    atomic_int unhealthy[DNSTT_TUNNELS_MAX];
    atomic_int rr;   /* penghitung round-robin */
};

dnstt_tunnels *dnstt_tunnels_new(int n) {
    if (n < 1) n = 1;
    if (n > DNSTT_TUNNELS_MAX) n = DNSTT_TUNNELS_MAX;
    dnstt_tunnels *t = calloc(1, sizeof *t);
    if (!t) return NULL;
    t->n = n;
    atomic_init(&t->rr, 0);
    for (int i = 0; i < DNSTT_TUNNELS_MAX; i++) {
        atomic_init(&t->dead[i], 0);
        atomic_init(&t->unhealthy[i], 0);
    }
    return t;
}
void dnstt_tunnels_free(dnstt_tunnels *t) { free(t); }
int dnstt_tunnels_count(const dnstt_tunnels *t) { return t ? t->n : 0; }

void dnstt_tunnels_set(dnstt_tunnels *t, int idx, dnstt_enet_session *enet) {
    if (!t || idx < 0 || idx >= t->n) return;
    t->enet[idx] = enet;
    atomic_store(&t->dead[idx], enet ? 0 : 1);
    atomic_store(&t->unhealthy[idx], 0);
}
dnstt_enet_session *dnstt_tunnels_smux(const dnstt_tunnels *t, int idx) {
    if (!t || idx < 0 || idx >= t->n) return NULL;
    return t->enet[idx];
}
void dnstt_tunnels_mark_dead(dnstt_tunnels *t, int idx) {
    if (!t || idx < 0 || idx >= t->n) return;
    atomic_store(&t->dead[idx], 1);
}
int dnstt_tunnels_is_dead(const dnstt_tunnels *t, int idx) {
    if (!t || idx < 0 || idx >= t->n) return 1;
    return atomic_load(&t->dead[idx]);
}
int dnstt_tunnels_alive_count(const dnstt_tunnels *t) {
    if (!t) return 0;
    int n = 0;
    for (int i = 0; i < t->n; i++) if (!atomic_load(&t->dead[i])) n++;
    return n;
}
void dnstt_tunnels_set_unhealthy(dnstt_tunnels *t, int idx, int on) {
    if (!t || idx < 0 || idx >= t->n) return;
    atomic_store(&t->unhealthy[idx], on ? 1 : 0);
}
int dnstt_tunnels_is_unhealthy(const dnstt_tunnels *t, int idx) {
    if (!t || idx < 0 || idx >= t->n) return 1;
    return atomic_load(&t->unhealthy[idx]);
}
int dnstt_tunnels_pick(dnstt_tunnels *t) {
    if (!t || t->n <= 0) return -1;
    /* Coba paling banyak n kali (satu putaran penuh): lewati yang mati. */
    /* Putaran 1: hanya yang hidup DAN sehat. Putaran 2 (semua tidak
     * sehat): yang hidup saja, supaya tidak putus total. */
    for (int pass = 0; pass < 2; pass++)
    for (int attempt = 0; attempt < t->n; attempt++) {
        int idx = atomic_fetch_add(&t->rr, 1) % t->n;
        if (idx < 0) idx += t->n;   /* jaga-jaga bila rr negatif (overflow) */
        if (!atomic_load(&t->dead[idx]) &&
            (pass == 1 || !atomic_load(&t->unhealthy[idx])))
            return idx;
    }
    return -1;
}
