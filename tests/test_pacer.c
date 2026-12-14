/* Simulasi pacer di jalur DNS lossy: QPS harus naik saat bersih,
 * turun saat loss/RTT bloat, dan tidak pernah lewat plafon. */
#include <stdio.h>
#include <assert.h>
#include "../src/pacer.h"

int main(void) {
    embeng_pacer p;
    pacer_init(&p, 20, 5, 60, 4, 0);

    /* Pacing: burst 4, lalu harus menunggu. */
    int sent = 0;
    for (int i = 0; i < 10; i++) sent += pacer_try_send(&p, 0);
    assert(sent == 4);
    assert(pacer_wait_ms(&p, 0) > 0);
    printf("burst ok: %d, wait %u ms\n", sent, pacer_wait_ms(&p, 0));

    /* Jalur bersih 10 detik: QPS naik mendekati plafon 60. */
    uint64_t t = 0;
    for (int s = 0; s < 20; s++) {
        t += 500;
        for (int i = 0; i < 30; i++) {
            pacer_try_send(&p, t);
            pacer_on_result(&p, 80, t);
        }
    }
    printf("bersih: qps=%.1f\n", p.qps);
    assert(p.qps > 40 && p.qps <= 60);

    /* Jalur ditahan: loss 50% + RTT bloat -> QPS dipotong. */
    double before = p.qps;
    for (int s = 0; s < 6; s++) {
        t += 500;
        for (int i = 0; i < 30; i++) {
            pacer_try_send(&p, t);
            pacer_on_result(&p, (i % 2) ? -1 : 900, t);
        }
    }
    printf("lossy: qps %.1f -> %.1f\n", before, p.qps);
    assert(p.qps < before * 0.6);
    assert(p.qps >= 5);

    printf("SEMUA LULUS\n");
    return 0;
}
