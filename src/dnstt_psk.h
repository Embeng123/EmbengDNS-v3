#ifndef DNSTT_PSK_H
#define DNSTT_PSK_H
#include <stddef.h>
#include <stdint.h>
/* dnstt_io: adapter baca/tulis persis (dulu di dnstt_noise.h). */
typedef int (*dnstt_io_write_fn)(void *ctx, const uint8_t *buf, size_t len);
typedef int (*dnstt_io_read_fn)(void *ctx, uint8_t *buf, size_t len);
typedef struct {
    void *ctx;
    dnstt_io_write_fn write_all;
    dnstt_io_read_fn read_exact;
} dnstt_io;
/* Static PSK + ChaCha20-Poly1305 pengganti Noise NK (v3, keputusan
 * Paulina 2026-12-15: tanpa forward secrecy diterima, yang penting
 * ringan + cepat). Framing SAMA persis jalur Noise lama: prefix
 * panjang uint16 BE, plaintext <=4096 byte per pesan, tag 16 byte.
 * Jadi KCP/smux/datagram di atasnya tidak berubah.
 *
 * Kunci: PSK 32 byte = hex 64 char di link akun
 * (embeng://<hex>@...), label UI "Kunci (PSK)". Hex itu RAHASIA:
 * siapa pun yang punya link bisa menyamar jadi server DAN jadi
 * client. Link lama tetap terbaca (hex yang sama); migrasi server
 * cukup tulis hex lama itu ke file PSK, sekali saja.
 *
 * Handshake 1 RTT, 2 pesan framed:
 *   C->S: salt_c 16B acak || AEAD_kc("embeng-psk-v1-c")
 *   S->C: salt_s 16B acak || AEAD_ks("embeng-psk-v1-s")
 * kc/ks = HKDF-BLAKE2s(PSK, salt=salt_c||salt_s, info arah).
 * Anti-replay: salt acak DUA arah — rekaman hello client yang
 * diputar ulang ketemu salt_s baru, kunci sesi beda, proof/data
 * lama tidak akan terdekripsi; server tidak menerima data apa
 * pun sebelum proof client valid. Nonce ChaChaPoly = counter
 * u64 monoton per arah (mulai 0 sesudah handshake; proof memakai
 * nonce khusus 0xFFFFFFFFFFFFFFFE supaya tidak bentrok counter
 * data). Stream terurut (KCP), jadi counter tidak pernah mundur;
 * frame replay di tengah sesi gagal tag karena nonce sudah lewat.
 *
 * Kunci datagram murni diturunkan dari PSK+salt yang sama
 * (info "embeng-dgram-v2"), menggantikan turunan handshake hash
 * Noise. UDP murni tetap datagram, tidak berubah.
 *
 * AEAD memakai cipherstate ChaChaPoly noise-c yang sudah ada —
 * tidak ada library baru. Modul Noise NK (handshakestate/dh/dll)
 * sudah dibuang dari Makefile. */
typedef struct dnstt_psk dnstt_psk;
/* Handshake sebagai client dengan PSK 32 byte. NULL bila gagal
 * (termasuk PSK salah: proof server tidak valid). */
dnstt_psk *dnstt_psk_client_new(const dnstt_io *io, const uint8_t psk[32]);
/* Handshake sebagai server dengan PSK 32 byte. NULL bila proof
 * client tidak valid (PSK salah / replay / sampah). */
dnstt_psk *dnstt_psk_server_new(const dnstt_io *io, const uint8_t psk[32]);
/* Buat PSK acak baru (untuk -gen-key server). 0 = ok. */
int dnstt_psk_gen(uint8_t psk_out[32]);
int dnstt_psk_write(dnstt_psk *p, const uint8_t *buf, size_t len);
int dnstt_psk_read(dnstt_psk *p, uint8_t *buf, size_t len);
void dnstt_psk_free(dnstt_psk *p);
/* Kunci datagram murni sesi ini (32 byte). 0 ok. */
int dnstt_psk_dgram_key(dnstt_psk *p, uint8_t out32[32]);
#endif
