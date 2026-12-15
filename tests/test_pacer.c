/* Simulasi pacer di jalur DNS lossy: QPS harus naik saat bersih,
 * turun saat loss/RTT bloat, dan tidak pernah lewat plafon.
 * Termasuk pola produksi jitter fix 2026-12-15: hasil dilaporkan
 * per respons sukses + per query kedaluwarsa (loss), penyebutnya
 * hasil terlapor — loss 50% harus memotong QPS, bukan menaikkannya
 * ke plafon seperti pola umpan lama. */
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

    /* Pola produksi: kirim sebatas token tiap 10 ms, separuh query
     * hilang; yang dilaporkan = respons sukses + query hilang.
     * QPS awal 40 (awal client baru) TIDAK boleh naik ke plafon
     * 240 — harus turun menuju lantai. Pola umpan lama (loss cuma
     * 1x/500ms, penyebut token) menaikkan QPS 80 -> 240 pada
     * kondisi yang sama. */
    pacer_init(&p, 40, 20, 240, 6, 0);
    long n = 0;
    for (uint64_t now = 0; now <= 30000; now += 10) {
        while (pacer_try_send(&p, now)) {
            n++;
            pacer_on_result(&p, (n % 2) ? 200 : -1, now);
        }
    }
    printf("produksi loss 50%%: qps akhir=%.1f\n", p.qps);
    assert(p.qps <= 25);

    /* Pola produksi bersih: semua query dibalas -> QPS naik. */
    pacer_init(&p, 40, 20, 240, 6, 0);
    for (uint64_t now = 0; now <= 30000; now += 10) {
        while (pacer_try_send(&p, now))
            pacer_on_result(&p, 200, now);
    }
    printf("produksi bersih: qps akhir=%.1f\n", p.qps);
    assert(p.qps > 100 && p.qps <= 240);

    /* Idle: cuma 1 laporan RTT/500ms selama 60 dtk -> QPS diam. */
    pacer_init(&p, 40, 20, 240, 6, 0);
    for (uint64_t now = 500; now <= 60000; now += 500)
        pacer_on_result(&p, 200, now);
    printf("idle: qps=%.1f\n", p.qps);
    assert(p.qps == 40);

    /* Ramp bersih ke laju mode besar: dari 40 QPS harus mencapai
     * >2.000 QPS (kebutuhan ~20 Mbps TXT 1.101 B/respons) dalam
     * hitungan detik, bukan puluhan detik, tanpa lewat plafon. */
    pacer_init(&p, 40, 20, 6720, 6, 0);
    for (uint64_t now = 500; now <= 12000; now += 500)
        for (int i = 0; i < 64; i++) pacer_on_result(&p, 80, now);
    printf("ramp bersih 12 dtk: qps=%.1f\n", p.qps);
    assert(p.qps > 2000 && p.qps <= 6720);

    /* Rate-limit mendadak: loss 50% memotong tegas, sesi tetap
     * punya lantai QPS (degradasi, bukan putus). */
    double hi = p.qps;
    for (uint64_t now = 12500; now <= 14500; now += 500)
        for (int i = 0; i < 64; i++)
            pacer_on_result(&p, (i % 2) ? -1 : 300, now);
    printf("rate-limit: qps %.1f -> %.1f\n", hi, p.qps);
    assert(p.qps < hi * 0.25 && p.qps >= 20);
    /* Konsistensi: pemulihan bersih 10 detik tidak menembus
     * plafon belajar (titik pemicu limit), anti burst->runtuh. */
    for (uint64_t now = 15000; now <= 24500; now += 500)
        for (int i = 0; i < 64; i++) pacer_on_result(&p, 80, now);
    printf("pemulihan tertahan plafon belajar: qps=%.1f (pemicu %.1f)\n",
           p.qps, hi);
    assert(p.qps <= hi * 0.86);

    /* Pacer bersama: dua tunnel berbagi satu bucket/plafon. */
    embeng_pacer_shared sp = { .mu = PTHREAD_MUTEX_INITIALIZER };
    pacer_shared_init(&sp, 40, 20, 480, 6, 0); /* tunnel 1 */
    pacer_shared_init(&sp, 40, 20, 480, 6, 0); /* tunnel 2 */
    int shared_sent = 0;
    for (int i = 0; i < 20; i++) shared_sent += pacer_shared_try_send(&sp, 0);
    printf("pacer bersama: burst total=%d users=%d\n",
           shared_sent, pacer_shared_users(&sp));
    assert(shared_sent == 6); /* bukan 6 per tunnel */
    assert(pacer_shared_users(&sp) == 2);
    pacer_shared_release(&sp);
    pacer_shared_release(&sp);
    assert(pacer_shared_users(&sp) == 0);

    printf("SEMUA LULUS\n");
    return 0;
}
