/* Query DNS pendamping berkala (client saja).
 * Query A asli untuk domain pendamping (dan www.-nya) lewat resolver
 * operator yang sama dengan terowongan; jawabannya tidak dipakai dan
 * tidak sampai ke server. Jalan di thread + soket UDP terpisah dari
 * jalur data, semua kegagalan diam/diabaikan — pendamping boleh mati,
 * terowongan tidak boleh ikut mati. Tanpa log sama sekali. */
#pragma once
#include <stddef.h>
#include <sys/socket.h>

#define DNSTT_DECOY_BURST 4        /* query rapat saat baru terhubung */
#define DNSTT_DECOY_INTERVAL_S 5   /* jeda berkala sesudahnya */
/* Tunda burst pertama: mesin tidak bisa melihat fase cek di Kotlin
 * (Cek 1/3-3/3 sesudah listener buka), jadi burst awal ditahan
 * selama ini sejak thread mulai supaya tidak berebut resolver
 * dengan cek. Cek normal selesai jauh sebelum ini; cek yang sangat
 * lambat masih mungkin berbarengan di ekornya. */
#define DNSTT_DECOY_START_DELAY_S 30
#define DNSTT_DECOY_MAX_DOMAIN 253

typedef struct {
    struct sockaddr_storage resolver; /* alamat resolver operator (disalin) */
    socklen_t resolver_len;
    char domain[DNSTT_DECOY_MAX_DOMAIN + 1];
    int burst;        /* 0 = pakai DNSTT_DECOY_BURST */
    int interval_s;   /* 0 = pakai DNSTT_DECOY_INTERVAL_S */
    int start_delay_s; /* 0 = pakai DNSTT_DECOY_START_DELAY_S; <0 = tanpa tunda (tes) */
} dnstt_decoy_cfg;

/* Nama query pendamping ke-n: tiap query ke-4 domain polos, sisanya
 * www.domain (rasio 3:1 untuk www). */
int dnstt_decoy_qname(const char *domain, unsigned long idx, char *out, size_t out_cap);

/* Jalankan pengirim pendamping di thread terpisah (detached).
 * Mengembalikan 0 bila thread jalan, -1 bila gagal. Thread hidup
 * selama proses mesin; proses mesin dimatikan Kotlin tiap putus /
 * sambung ulang, jadi tidak ada thread/soket yang bocor antar-sesi. */
int dnstt_decoy_start(const dnstt_decoy_cfg *cfg);
