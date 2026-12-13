#ifndef DNSTT_DGRAM_H
#define DNSTT_DGRAM_H
#include <stddef.h>
#include <stdint.h>
#include <netinet/in.h>
#include "dnstt_dns.h"
/* Jalur datagram murni v2 (EmbengDNS v3): datagram UDP aplikasi dibawa
 * langsung sebagai query DNS, tanpa lewat stream TCP smux/KCP.
 *
 * Satu fragmen (di dalam payload DNS, sesudah CID+padding di upstream /
 * di dalam unit framed downstream):
 *   header 19 byte + ciphertext + tag 16 byte
 *   [0,2)   magic "DG"
 *   [2,4)   total_len u16 BE = 19 + ciphertext_len + 16
 *   [4,8)   dgram_id u32 BE (counter pengirim, mulai dari u32 acak)
 *   [8]     frag_idx u8, [9] frag_total u8 (0 = poll, lihat bawah)
 *   [10,14) peer_ip 4B BE (upstream = IP tujuan; downstream = IP sumber)
 *   [14,16) peer_port u16 BE (upstream = port tujuan; downstream = port sumber)
 *   [16,18) app_port u16 BE (upstream = port sumber UDP aplikasi;
 *           downstream = gema)
 *   [18]    flags u8 = 0 (reserved)
 *   AAD = byte header [2,19). Nonce u64 =
 *   (dir<<56)|(dgram_id<<24)|(frag_idx<<16); dir 0 = client->server,
 *   1 = server->client. AEAD = ChaChaPoly noise-c.
 *
 * Poll: fragmen dengan frag_total=0, dgram_id=0, frag_idx=0, plaintext
 * kosong + tag (total 35 byte). Poll TIDAK masuk reassembly; server
 * menjawabnya dengan fragmen downstream yang antre atau kosong.
 *
 * Peta peer: kunci (ip, port, app_port). Batasan yang didokumentasikan:
 * dua datagram aplikasi ke tujuan sama dari app port berbeda conflates
 * (last-wins) di server — sama seperti relay lama; wajar untuk
 * pemakaian DNS.
 *
 * Cipher dipakai SATU thread saja — jangan kunci, jangan bagi.
 * Modul ini tidak menulis log. */
#define DNSTT_DGRAM_HDR_LEN 19
#define DNSTT_DGRAM_TAG_LEN 16
#define DNSTT_DGRAM_MAX_PLAINTEXT 16384
#define DNSTT_DGRAM_MAX_FRAGS 255
/* Plafon plaintext satu fragmen downstream (2026-12-12, TURN):
 * budget mengikuti kapasitas respons mode+EDNS aktual sesi, tapi
 * satu fragmen tidak pernah lebih dari ini. 512 cukup membuat
 * balasan TURN/STUN (~200-350 byte) dan frame suara utuh dalam
 * SATU fragmen, sementara respons wire yang membawa satu fragmen
 * penuh tetap jauh di bawah batas EDNS yang diiklankan resolver
 * (mode AAAA: payload ~549 byte -> wire ~1,1 KB < 1232), jadi
 * tidak memancing fragmentasi IP / penolakan resolver operator.
 * Fragmen lebih besar juga berarti satu respons hilang membuang
 * lebih banyak byte tanpa kirim-ulang level tunnel. */
#define DNSTT_DGRAM_DOWN_FRAG_CAP 512
/* Laporan counter kelas khusus client->server (2026-12-12): satu
 * datagram utuh ke tujuan 0.0.0.0:0 (bukan tujuan nyata) berisi
 * magic 4 byte numerik + 3 counter u64 BE (diterima pompa /
 * gugur burst / belum siap). Server mencegatnya sesudah dekripsi
 * sesi Noise, mencatat ke log server, TIDAK meneruskannya dan
 * TIDAK membuat entri peer. Magic numerik (bukan string) supaya
 * tidak ada penanda terbaca di binary client. */
#define DNSTT_DGRAM_COUNTER_LEN 28
#define DNSTT_DGRAM_COUNTER_MAGIC0 0x45
#define DNSTT_DGRAM_COUNTER_MAGIC1 0x43
#define DNSTT_DGRAM_COUNTER_MAGIC2 0x01
#define DNSTT_DGRAM_COUNTER_MAGIC3 0x9A
#define DNSTT_DGRAM_PEER_MAP_SIZE 256
#define DNSTT_DGRAM_PEER_TIMEOUT_MS 60000
#define DNSTT_DGRAM_PEER_LIVE_MS 30000
#define DNSTT_DGRAM_REASM_MAX 128
/* Batas umur reassembly tak lengkap: 5000 ms (diagnosa #66,
 * 2026-12-11). Dulu 1000 ms (Aturan 1 Gemini) — TERBUKTI terlalu
 * ketat di lapangan: balasan berisi data datang cuma ~1,8/dtk dan
 * antrean server FIFO antar 64 peer, jadi fragmen satu datagram
 * mudah tersebar melewati 1 detik — terutama paket QUIC (17 fragmen
 * downstream) — lalu slot dibersihkan dan datagram tidak pernah
 * lengkap (10 dari 352 balasan sampai aplikasi). 5000 ms = sapuan
 * server; fragmen usang ditahan 5 dtk bukan masalah (datagram memang
 * boleh dibuang, endpoint yang kirim ulang).
 * Header fragmen SUDAH 8 bit (frag_idx/frag_total u8, maks 255):
 * 1350 byte / 45 byte (MTU 80) = 30 fragmen > 16, jadi usulan 4 bit
 * (maks 16 fragmen) memang tidak muat — header TIDAK diubah. */
#define DNSTT_DGRAM_REASM_TIMEOUT_MS 5000

/* Turunkan kunci datagram 32 byte dari handshake hash Noise sesi
 * (HKDF BLAKE2s, info "embeng-dgram-v1"). Deterministik: hash sama ->
 * kunci sama. Bila langkah internal apa pun gagal, out di-nol-kan. */
void dnstt_dgram_derive_key(const uint8_t hash32[32], uint8_t out32[32]);

typedef struct dnstt_dgram_cipher dnstt_dgram_cipher;
/* dir 0 = up (client->server), 1 = down (server->client). */
dnstt_dgram_cipher *dnstt_dgram_cipher_new(const uint8_t key[32], int dir);
void dnstt_dgram_cipher_free(dnstt_dgram_cipher *c);
/* Enkripsi satu fragmen. Return total byte fragmen atau -1
 * (plaintext > maks, cap kurang, frag_idx >= frag_total > 0). */
long dnstt_dgram_encrypt(dnstt_dgram_cipher *c, uint32_t dgram_id, uint8_t frag_idx, uint8_t frag_total,
                         const uint8_t peer_ip[4], uint16_t peer_port, uint16_t app_port,
                         const uint8_t *plaintext, size_t plaintext_len,
                         uint8_t *out, size_t cap);
/* Dekripsi + verifikasi satu fragmen. Return panjang plaintext atau -1
 * (magic/len/tag salah, cap plaintext_out kurang). Field header
 * diisi hanya bila dekripsi sukses; pointer keluaran boleh NULL
 * bila pemanggil tidak butuh field itu. */
long dnstt_dgram_decrypt(dnstt_dgram_cipher *c, const uint8_t *frag, size_t frag_len,
                         uint32_t *dgram_id, uint8_t *frag_idx, uint8_t *frag_total,
                         uint8_t peer_ip[4], uint16_t *peer_port, uint16_t *app_port,
                         uint8_t *plaintext_out, size_t cap);
/* Bangun satu fragmen poll (35 byte). Return 35 atau -1. */
long dnstt_dgram_build_poll(dnstt_dgram_cipher *c, uint8_t *out, size_t cap);
/* Parse header saja (tanpa verifikasi tag). 0 ok, -1 magic/len salah.
 * total_len terisi panjang fragmen penuh menurut header. Pointer
 * keluaran boleh NULL bila pemanggil tidak butuh field itu. */
int dnstt_dgram_parse_header(const uint8_t *frag, size_t frag_len,
                             uint32_t *dgram_id, uint8_t *frag_idx, uint8_t *frag_total,
                             uint8_t peer_ip[4], uint16_t *peer_port, uint16_t *app_port,
                             size_t *total_len);
/* 1 bila frag_total == 0 (fragmen poll), 0 bila bukan / tidak terbaca. */
int dnstt_dgram_is_poll(const uint8_t *frag, size_t frag_len);

/* Anggaran plaintext per fragmen. Upstream: MTU sesi - 35 (MTU 80 ->
 * 45). Downstream: kapasitas response mode pada batas EDNS sesi
 * (limit, dijepit 512..4096) - (framed ? 2 : 0) - 35, dibatasi
 * DNSTT_DGRAM_DOWN_FRAG_CAP. Dulu downstream selalu dihitung pada
 * batas 512 (fragmen AAAA cuma 83 byte: balasan TURN 300 byte pecah
 * 4 fragmen dan satu fragmen hilang membatalkan satu round-trip
 * TURN dalam jendela 5 detiknya). Return 0 bila anggaran < 36
 * (jalur datagram tidak bisa dipakai pada sesi/mode itu) atau mode
 * tidak konkret (AUTO). Varian _down() = batas lantai 512 (perilaku
 * lama, tetap untuk pemanggil/tes lama). Varian _for_capacity()
 * menerima kapasitas yang sudah dihitung pemanggil (server memakai
 * cache kapasitasnya, bukan binary-search ulang per balasan). */
size_t dnstt_dgram_max_plaintext_up(int mtu);
size_t dnstt_dgram_max_plaintext_down(dnstt_mode mode);
size_t dnstt_dgram_max_plaintext_down_limit(dnstt_mode mode, int limit);
size_t dnstt_dgram_max_plaintext_down_for_capacity(dnstt_mode mode, int capacity);

/* ---------- peta peer (dengan expiry) ---------- */
typedef struct {
    uint8_t ip[4];
    uint16_t port;
    uint16_t app_port;
    struct sockaddr_in sender;
    uint32_t last_seen_ms;
    int used;
} dnstt_dgram_peer_entry;
typedef struct {
    dnstt_dgram_peer_entry e[DNSTT_DGRAM_PEER_MAP_SIZE];
} dnstt_dgram_peer_map;
void dnstt_dgram_peer_map_init(dnstt_dgram_peer_map *m);
/* Catat/ubah pengirim untuk kunci (ip, port, app_port). Bila penuh,
 * timpa entri yang last_seen-nya paling lama. */
void dnstt_dgram_peer_map_put(dnstt_dgram_peer_map *m, const uint8_t ip[4], uint16_t port, uint16_t app_port,
                              const struct sockaddr_in *sender, uint32_t now_ms);
/* Cari pengirim untuk kunci. 0 ketemu, -1 tidak ada. Catatan: get
 * TIDAK memeriksa expiry (tidak menerima now_ms) — pemanggil harus
 * memanggil sweep() berkala dengan waktu sekarang supaya entri
 * kedaluwarsa hilang. */
int dnstt_dgram_peer_map_get(dnstt_dgram_peer_map *m, const uint8_t ip[4], uint16_t port, uint16_t app_port,
                             struct sockaddr_in *sender_out);
/* Hapus entri yang idle >= 60 dtk. */
void dnstt_dgram_peer_map_sweep(dnstt_dgram_peer_map *m, uint32_t now_ms);
/* Jumlah entri yang beraktivitas < 30 dtk lalu. */
int dnstt_dgram_peer_map_live_count(dnstt_dgram_peer_map *m, uint32_t now_ms);

/* ---------- reassembly ---------- */
typedef struct dnstt_dgram_reasm dnstt_dgram_reasm;
dnstt_dgram_reasm *dnstt_dgram_reasm_new(void);
void dnstt_dgram_reasm_free(dnstt_dgram_reasm *r);
/* Feed SATU fragmen yang SUDAH didekripsi. Return 1 = datagram lengkap
 * (out_* terisi), 0 = diterima/belum lengkap, -1 = dibuang (poll,
 * frag_idx >= frag_total, frag_total tidak konsisten, total datagram
 * > 16384, cap out_datagram kurang, atau tidak ada slot reassembly
 * bebas). Kunci reassembly: (peer_ip, peer_port, app_port, dgram_id).
 * Fragmen duplikat (idx sama) dibuang diam-diam (return 0). */
int dnstt_dgram_reasm_feed(dnstt_dgram_reasm *r, uint32_t dgram_id, uint8_t frag_idx, uint8_t frag_total,
                           const uint8_t peer_ip[4], uint16_t peer_port, uint16_t app_port,
                           const uint8_t *plaintext, size_t plaintext_len, uint32_t now_ms,
                           uint8_t *out_datagram, size_t cap,
                           uint8_t peer_ip_out[4], uint16_t *peer_port_out, uint16_t *app_port_out,
                           size_t *out_len);
/* Buang reassembly tak lengkap yang berumur > 5 dtk. Return jumlah
 * slot yang dibersihkan (di hitung ke drop_expired, lihat bawah). */
int dnstt_dgram_reasm_sweep(dnstt_dgram_reasm *r, uint32_t now_ms);
/* Penghitung buangan downstream reassembly (diagnosa #66): supaya
 * balasan yang hilang di HP tidak lagi buta. Kategori: kedaluwarsa
 * (slot dibersihkan sapuan / slot cocok yang kedaluwarsa saat feed),
 * slot-penuh (tidak ada slot bebas), tidak-konsisten (frag_total
 * berubah di tengah datagram), lain (semua -1 lain: poll, frag_idx
 * salah, oversize, malloc gagal, cap kurang). Tanpa kunci: pemanggil
 * sesi memegang dgram_mu; pemakaian langsung (tes) satu thread.
 * Parameter keluaran boleh NULL. */
void dnstt_dgram_reasm_drop_stats(dnstt_dgram_reasm *r, uint64_t *expired_out, uint64_t *noslot_out,
                                  uint64_t *inconsistent_out, uint64_t *other_out);
#endif
