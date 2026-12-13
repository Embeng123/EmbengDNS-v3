#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "dnstt_kcp.h"
#define QMAX 512
typedef struct { uint8_t data[2048]; size_t len; } pkt_t;
typedef struct { pkt_t q[QMAX]; int head, tail; unsigned rng; int dropped; } link_t;
static int link_send(const uint8_t *pkt, size_t len, void *user) {
    link_t *l = user; l->rng = l->rng * 1103515245u + 12345u;
    if (((l->rng >> 16) % 100) < 15) { l->dropped++; return 0; }
    int next = (l->tail + 1) % QMAX; assert(next != l->head);
    memcpy(l->q[l->tail].data, pkt, len); l->q[l->tail].len = len; l->tail = next; return 0;
}
static void link_poll(link_t *l, dnstt_kcp *dst) {
    while (l->head != l->tail) { dnstt_kcp_input(dst, l->q[l->head].data, l->q[l->head].len); l->head = (l->head + 1) % QMAX; }
}
static uint8_t captured[2048]; static size_t captured_len;
static int capture(const uint8_t *pkt, size_t len, void *user) { (void)user; memcpy(captured, pkt, len); captured_len = len; return 0; }
int main(void) {
    int mtu = dnstt_kcp_mtu_for_domain("t.example.com");
    assert(mtu == 134);
    printf("mtu: OK (t.example.com = %d, sama dengan log dnstt-client Go)\n", mtu);
    dnstt_kcp *a = dnstt_kcp_new(0xAABBCCDD, mtu, capture, NULL); assert(a);
    assert(dnstt_kcp_send(a, (const uint8_t *)"hello", 5) == 5);
    captured_len = 0; dnstt_kcp_update(a, 0);
    assert(captured_len == 24 + 5);
    assert(captured[0] == 0xDD && captured[1] == 0xCC && captured[2] == 0xBB && captured[3] == 0xAA);
    assert(captured[4] == 81);
    assert(captured[20] == 5 && captured[21] == 0 && captured[22] == 0 && captured[23] == 0);
    assert(memcmp(captured + 24, "hello", 5) == 0);
    dnstt_kcp_free(a);
    printf("header segmen: OK (24 byte, PUSH, conv little-endian)\n");
    link_t ab = {0}, ba = {0}; ab.rng = 42; ba.rng = 1337;
    dnstt_kcp *A = dnstt_kcp_new(0x11223344, mtu, link_send, &ab);
    dnstt_kcp *B = dnstt_kcp_new(0x11223344, mtu, link_send, &ba);
    assert(A && B);
    uint8_t src[5000], dst[5000];
    for (int i = 0; i < 5000; i++) src[i] = (uint8_t)(i * 7 + 3);
    assert(dnstt_kcp_send(A, src, sizeof src) == (int)sizeof src);
    size_t got = 0; uint32_t now = 0;
    for (int iter = 0; iter < 200000 && got < sizeof dst; iter++) {
        now += 10; dnstt_kcp_update(A, now); dnstt_kcp_update(B, now);
        link_poll(&ab, B); link_poll(&ba, A);
        int r; while ((r = dnstt_kcp_recv(B, dst + got, sizeof dst - got)) > 0) got += (size_t)r;
    }
    assert(got == sizeof dst && memcmp(src, dst, sizeof src) == 0);
    printf("loopback lossy 15%%: OK (5000 byte utuh, %d paket hilang & dikirim ulang)\n", ab.dropped + ba.dropped);
    dnstt_kcp_free(A); dnstt_kcp_free(B);
    /* Regresi: tulis besar di MTU kecil. ikcp_send menolak satu
     * panggilan >= 128 segmen; di MTU 50 (mss 26) satu chunk Noise
     * 4112 byte = 159 segmen -> -2, dan ks_write yang me-retry tanpa
     * mengecilkan potongan macet selamanya (echo 20 KB mode A: 0 byte
     * setelah MTU sesi A mengecil ke 50). dnstt_kcp_send harus memotong
     * per <= 127*mss: kirim 20000 byte sekaligus harus kembali 20000
     * dan semuanya sampai utuh. */
    link_t ab50 = {0}, ba50 = {0};
    dnstt_kcp *A50 = dnstt_kcp_new(0x55667788, 50, link_send, &ab50);
    dnstt_kcp *B50 = dnstt_kcp_new(0x55667788, 50, link_send, &ba50);
    assert(A50 && B50);
    static uint8_t src50[20000], dst50[20000];
    for (int i = 0; i < 20000; i++) src50[i] = (uint8_t)(i * 11 + 7);
    int rc50 = dnstt_kcp_send(A50, src50, sizeof src50);
    assert(rc50 == (int)sizeof src50);
    size_t got50 = 0; uint32_t now50 = 0;
    for (int iter = 0; iter < 200000 && got50 < sizeof dst50; iter++) {
        now50 += 10; dnstt_kcp_update(A50, now50); dnstt_kcp_update(B50, now50);
        link_poll(&ab50, B50); link_poll(&ba50, A50);
        int r; while ((r = dnstt_kcp_recv(B50, dst50 + got50, sizeof dst50 - got50)) > 0) got50 += (size_t)r;
    }
    assert(got50 == sizeof dst50 && memcmp(src50, dst50, sizeof src50) == 0);
    dnstt_kcp_free(A50); dnstt_kcp_free(B50);
    printf("mtu 50 tulis 20000 byte sekaligus: OK (send kembali 20000, semua sampai utuh)\n");
    printf("SEMUA TEST KCP WRAPPER LULUS\n");
    return 0;
}
