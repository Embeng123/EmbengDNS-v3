#pragma once
#include <stddef.h>
#include "dnstt_enet.h"
/* Terowongan paralel / bonding (kecepatan v1, 2026-12-10).
 * Satu "terowongan" = satu sesi DNSTT (ClientID + Noise + KCP + enet
 * sendiri) ke server yang sama. Client membuka N terowongan (default
 * 2, maks 7); tiap koneksi TCP lokal baru diarahkan ke salah satu
 * terowongan secara round-robin, jadi beban terbagi dan speed
 * mendekati dikali N. Bila satu terowongan mati (open stream gagal),
 * ia ditandai mati dan tidak dipakai lagi — terowongan lain tetap
 * jalan. Modul ini HANYA mengatur pemilihan + status hidup/mati;
 * sesi DNSTT-nya dibuat/dikelola main.c. */
#define DNSTT_TUNNELS_DEFAULT 2
#define DNSTT_TUNNELS_MAX     7

typedef struct dnstt_tunnels dnstt_tunnels;
/* n = jumlah terowongan (dijepit ke 1..DNSTT_TUNNELS_MAX). */
dnstt_tunnels *dnstt_tunnels_new(int n);
void dnstt_tunnels_free(dnstt_tunnels *t);
int dnstt_tunnels_count(const dnstt_tunnels *t);
/* Pasang sesi enet untuk terowongan idx (0..n-1). */
void dnstt_tunnels_set(dnstt_tunnels *t, int idx, dnstt_enet_session *enet);
dnstt_enet_session *dnstt_tunnels_smux(const dnstt_tunnels *t, int idx);
/* Tandai terowongan idx mati (jangan dipakai lagi). */
void dnstt_tunnels_mark_dead(dnstt_tunnels *t, int idx);
int dnstt_tunnels_is_dead(const dnstt_tunnels *t, int idx);
/* Jumlah terowongan yang masih hidup. */
int dnstt_tunnels_alive_count(const dnstt_tunnels *t);
/* Pilih terowongan hidup berikutnya (round-robin). Mengembalikan idx
 * atau -1 bila semua mati. Aman dipanggil dari banyak thread. */
/* Kesehatan per terowongan (2026-12-17): tidak sehat = sesi masih  * ada tapi stream beruntun gagal / tidak ada data turun padahal ada  * kiriman. pick() melewatinya selama ada terowongan sehat lain;  * bila semua tidak sehat, pick() tetap memilih (jangan putus total).  * set() memasang sesi baru dan membersihkan mati + tidak sehat. */ void dnstt_tunnels_set_unhealthy(dnstt_tunnels *t, int idx, int on); int dnstt_tunnels_is_unhealthy(const dnstt_tunnels *t, int idx); int dnstt_tunnels_pick(dnstt_tunnels *t);

