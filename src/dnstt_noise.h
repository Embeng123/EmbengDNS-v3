#ifndef DNSTT_NOISE_H
#define DNSTT_NOISE_H
#include <stddef.h>
#include <stdint.h>
/* Noise NK (25519_ChaChaPoly_BLAKE2s) ala DNSTT, di atas noise-c.
 * Transport DNSTT: setiap pesan Noise dibingkai prefix panjang
 * uint16 big-endian; data ditransport dalam potongan <=4096 byte
 * plaintext per pesan. Prologue: "dnstt 2020-04-13". */
typedef int (*dnstt_io_write_fn)(void *ctx, const uint8_t *buf, size_t len); /* 0 = sukses, tulis semua */
typedef int (*dnstt_io_read_fn)(void *ctx, uint8_t *buf, size_t len);       /* 0 = sukses, baca persis len */
typedef struct {
    void *ctx;
    dnstt_io_write_fn write_all;
    dnstt_io_read_fn read_exact;
} dnstt_io;
typedef struct dnstt_noise dnstt_noise;
/* Handshake sebagai client DNSTT: server_pubkey = pubkey server 32 byte
 * (hex 64 char di config dnstt-client). NULL bila gagal. */
dnstt_noise *dnstt_noise_client_new(const dnstt_io *io, const uint8_t server_pubkey[32]);
/* Handshake sebagai server DNSTT (responder NK) dengan privkey 32 byte.
 * Payload msg1 dari client dibaca lalu diabaikan (persis noise.NewServer
 * Go yang menolak payload — bedanya: kita toleran, payload dibuang). */
dnstt_noise *dnstt_noise_server_new(const dnstt_io *io, const uint8_t privkey[32]);
/* Buat pasangan kunci server baru (untuk -gen-key). 0 = ok. */
int dnstt_noise_gen_keypair(uint8_t privkey_out[32], uint8_t pubkey_out[32]);
int dnstt_noise_write(dnstt_noise *n, const uint8_t *buf, size_t len);   /* 0 ok */
int dnstt_noise_read(dnstt_noise *n, uint8_t *buf, size_t len);          /* baca persis len, 0 ok */
void dnstt_noise_free(dnstt_noise *n);
/* Ambil kunci datagram v2 (32 byte) yang diturunkan dari handshake
 * hash Noise sesi (HKDF BLAKE2s, info "embeng-dgram-v1"). 0 + kunci
 * terisi bila jalur datagram siap, -1 bila tidak (handshake hash
 * tidak bisa dibaca / KDF gagal — jalur datagram mati, fail-closed;
 * transport TCP tidak terpengaruh). */
int dnstt_noise_dgram_key(dnstt_noise *n, uint8_t out32[32]);
/* Turunkan pubkey (32 byte) dari privkey server (32 byte) — buat tes. */
int dnstt_noise_pubkey_from_privkey(const uint8_t privkey[32], uint8_t pubkey_out[32]);
#endif
