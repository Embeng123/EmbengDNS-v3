/* Regression test perbaikan performa/bug 2026-12-15:
 * - gerbang pra-autentikasi server: paket sampah/PSK salah tidak
 *   membuat sesi (host ENet + thread), hello sah membuat sesi;
 * - antrean downstream: paket yang dilewati kembali ke kepala
 *   dengan urutan asal (anti head-of-line blocking).
 * White-box: include dnstt_server.c langsung (pola
 * test_dgram_starvation), Makefile mengecualikan file itu dari
 * daftar sumber untuk biner tes ini. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include "../src/dnstt_server.c"

static int fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("GAGAL: "); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

static int dummy_send(void *ctx, const void *addr, size_t addr_len,
                      const uint8_t *wire, size_t len) {
    (void)ctx; (void)addr; (void)addr_len; (void)wire; (void)len;
    return 0;
}
static void test_rng(uint8_t *buf, size_t n) { memset(buf, 0x5A, n); }

static int send_query(dnstt_server *sv, const dnstt_client_id *cid,
                      const uint8_t *pkt, size_t pkt_len) {
    char qname[DNSTT_QNAME_MAX];
    const uint8_t *pkts[1] = { pkt };
    size_t lens[1] = { pkt_len };
    if (dnstt_encode_qname_multi(cid, pkts, lens, 1, "t.example.com",
                                 test_rng, qname, sizeof qname) < 0)
        return -1;
    uint8_t wire[2048];
    int w = dnstt_build_query_wire_typed_edns(0x1234, qname,
                                              dnstt_mode_qtype(DNSTT_MODE_TXT),
                                              1400, wire, sizeof wire);
    if (w <= 0) return -1;
    int token = 1;
    dnstt_server_input(sv, &token, sizeof token, wire, (size_t)w);
    return 0;
}

static int session_count(dnstt_server *sv) {
    pthread_mutex_lock(&sv->tab_mu);
    int n = 0;
    for (srv_session *ss = sv->sessions; ss; ss = ss->next) n++;
    pthread_mutex_unlock(&sv->tab_mu);
    return n;
}

int main(void) {
    uint8_t psk[32];
    memset(psk, 0x42, sizeof psk);
    dnstt_server_transport tp = { NULL, dummy_send };
    dnstt_server *sv = dnstt_server_new(&tp, "t.example.com", psk,
                                        "127.0.0.1:9", DNSTT_MODE_TXT, 1400);
    CHECK(sv != NULL, "server gagal dibuat");
    if (!sv) return 1;

    dnstt_client_id cid;
    memset(cid.id, 0x11, sizeof cid.id);

    /* 1) Paket 'E' sampah untuk conv baru: tidak boleh ada sesi. */
    uint8_t junk[64];
    memset(junk, 0x77, sizeof junk);
    junk[0] = 0x01; junk[1] = 0x02; junk[2] = 0x03; junk[3] = 0x04;
    junk[4] = 'E'; junk[5] = 57; junk[6] = 0;
    CHECK(send_query(sv, &cid, junk, sizeof junk) == 0, "query sampah gagal kirim");
    CHECK(session_count(sv) == 0,
          "paket sampah membuat sesi (pra-auth bocor), sesi=%d",
          session_count(sv));

    /* 2) Hello dengan PSK salah: tetap tidak ada sesi. */
    uint8_t wrong_psk[32];
    memset(wrong_psk, 0x99, sizeof wrong_psk);
    uint8_t hello[DNSTT_PSK_HELLO_LEN];
    dnstt_psk_pkt *cst = NULL;
    CHECK(dnstt_psk_pkt_client_hello(wrong_psk, hello, &cst) == 0,
          "hello PSK salah gagal dibuat");
    uint8_t hpkt[7 + DNSTT_PSK_HELLO_LEN];
    hpkt[0] = 0x05; hpkt[1] = 0x06; hpkt[2] = 0x07; hpkt[3] = 0x08;
    hpkt[4] = 'H'; hpkt[5] = DNSTT_PSK_HELLO_LEN; hpkt[6] = 0;
    memcpy(hpkt + 7, hello, DNSTT_PSK_HELLO_LEN);
    CHECK(send_query(sv, &cid, hpkt, sizeof hpkt) == 0, "query hello salah gagal kirim");
    CHECK(session_count(sv) == 0,
          "hello PSK salah membuat sesi, sesi=%d", session_count(sv));
    dnstt_psk_pkt_free(cst);

    /* 3) Hello sah: sesi dibuat. */
    cst = NULL;
    CHECK(dnstt_psk_pkt_client_hello(psk, hello, &cst) == 0,
          "hello sah gagal dibuat");
    memcpy(hpkt + 7, hello, DNSTT_PSK_HELLO_LEN);
    CHECK(send_query(sv, &cid, hpkt, sizeof hpkt) == 0, "query hello sah gagal kirim");
    CHECK(session_count(sv) == 1,
          "hello sah tidak membuat sesi, sesi=%d", session_count(sv));
    dnstt_psk_pkt_free(cst);
    if (!fails) printf("gerbang pra-auth: OK\n");

    /* 4) Antrean downstream: requeue paket yang dilewati
     * mempertahankan urutan asal (stash = paling awal). */
    {
        uint8_t qcid[8] = { 9, 9, 9, 9, 9, 9, 9, 9 };
        uint8_t *pkts[3];
        size_t lens[3] = { 3, 2, 4 };
        uint32_t mss[3] = { 1000, 1001, 1002 };
        const char *vals[3] = { "aaa", "bb", "cccc" };
        for (int i = 0; i < 3; i++) {
            pkts[i] = malloc(lens[i]);
            memcpy(pkts[i], vals[i], lens[i]);
        }
        queue_requeue_front(sv, qcid, pkts, lens, mss, 3);
        pthread_mutex_lock(&sv->dq_mu);
        cid_queue *q = queue_for(sv, qcid, 0);
        int ok = q && q->stash && q->stash_len == 3 &&
                 memcmp(q->stash, "aaa", 3) == 0 && q->stash_ms == 1000 &&
                 q->head && q->head->len == 2 &&
                 memcmp(q->head->data, "bb", 2) == 0 &&
                 q->head->next && q->head->next->len == 4 &&
                 memcmp(q->head->next->data, "cccc", 4) == 0;
        pthread_mutex_unlock(&sv->dq_mu);
        CHECK(ok, "urutan requeue antrean downstream rusak");
        if (ok) printf("requeue downstream: OK\n");
    }

    dnstt_server_free(sv);
    if (fails) { printf("ADA %d KEGAGALAN\n", fails); return 1; }
    printf("SEMUA TEST LULUS\n");
    return 0;
}
