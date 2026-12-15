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
 * ringan + cepat). Jalur stream lama memakai prefix panjang
 * uint16 BE, plaintext <=4096 byte per pesan, tag 16 byte;
 * jalur ENet per paket ada di bawah.
 *
 * Kunci: PSK 32 byte = hex 64 char di link akun
 * (embeng://<hex>@...), label UI "Kunci (PSK)". Hex itu RAHASIA:
 * siapa pun yang punya link bisa menyamar jadi server DAN jadi
 * client. Link lama tetap terbaca (hex yang sama); migrasi server
 * cukup tulis hex lama itu ke file PSK, sekali saja.
 *
 * Handshake 1 RTT, 2 pesan:
 *   C->S: salt_c 16B acak || AEAD proof "embeng-psk-v1"
 *         (kunci HKDF info "embeng-psk-v1 proof-c", salt=salt_c)
 *   S->C: salt_s 16B acak || AEAD proof "embeng-psk-v1"
 *         (kunci sesi s2c)
 * kc/ks = HKDF-BLAKE2s(PSK, salt=salt_c||salt_s,
 * info "embeng-psk-v1 c2s" / "embeng-psk-v1 s2c").
 * Anti-replay: salt acak DUA arah — rekaman hello client yang
 * diputar ulang ketemu salt_s baru, kunci sesi beda, proof/data
 * lama tidak akan terdekripsi; server tidak menerima data apa
 * pun sebelum proof client valid. Nonce ChaChaPoly = counter
 * u64 monoton per arah (mulai 0 sesudah handshake; proof memakai
 * nonce khusus 0xFFFFFFFFFFFFFFFE supaya tidak bentrok counter
 * data). Stream lama terurut, jadi counter tidak pernah mundur;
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
/* ===== PSK per paket (ENet v3) =====
 * Handshake sama (salt dua arah + proof), tapi dibawa sebagai
 * paket DNS utuh, bukan frame stream. Sesudah handshake tiap
 * paket ENet dienkripsi ChaChaPoly dengan nonce counter yang
 * ikut dikirim (4 byte LE di depan ciphertext) karena paket DNS
 * bisa hilang/berurutan acak — counter stream tidak bisa dipakai.
 * Replay: jendela geser 1024 counter di penerima.
 * Ukuran hello/reply: DNSTT_PSK_HELLO_LEN byte. */
#define DNSTT_PSK_HELLO_LEN 45
typedef struct dnstt_psk_pkt dnstt_psk_pkt;
/* Client: buat hello; state disimpan di *state_out (bebaskan
 * dengan dnstt_psk_pkt_free bila reply tidak pernah datang). */
int dnstt_psk_pkt_client_hello(const uint8_t psk[32], uint8_t hello[DNSTT_PSK_HELLO_LEN],
                               dnstt_psk_pkt **state_out);
/* Client: proses reply server -> kunci sesi siap. 0 ok. */
int dnstt_psk_pkt_client_finish(dnstt_psk_pkt *st, const uint8_t *reply, size_t len);
/* Server: proses hello client, buat reply + kunci sesi siap.
 * -1 = proof salah (PSK salah/sampah): diam, jangan balas. */
int dnstt_psk_pkt_server_hello(const uint8_t psk[32], const uint8_t *hello, size_t len,
                               uint8_t reply[DNSTT_PSK_HELLO_LEN],
                               dnstt_psk_pkt **state_out);
/* Enkripsi satu paket: out = counter(4) || ct || tag(16).
 * Return panjang out, -1 gagal. Aman multi-thread. */
long dnstt_psk_pkt_encrypt(dnstt_psk_pkt *st, const uint8_t *plain, size_t len,
                           uint8_t *out, size_t cap);
/* Dekripsi satu paket; -1 = tag salah/replay/terlalu tua. */
long dnstt_psk_pkt_decrypt(dnstt_psk_pkt *st, const uint8_t *pkt, size_t len,
                           uint8_t *out, size_t cap);
int dnstt_psk_pkt_dgram_key(dnstt_psk_pkt *st, uint8_t out32[32]);
/* Verifikasi proof hello client tanpa alokasi state (gerbang
 * sebelum server membuat sesi). 0 = valid. */
int dnstt_psk_pkt_server_verify(const uint8_t psk[32],
                                const uint8_t *hello, size_t len);
void dnstt_psk_pkt_free(dnstt_psk_pkt *st);
