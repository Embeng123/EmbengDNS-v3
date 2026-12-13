#ifndef DNSTT_SMUX_H
#define DNSTT_SMUX_H
#include <stddef.h>
#include <stdint.h>
#include "dnstt_noise.h" /* untuk dnstt_io */
/* Client smux v2 (xtaci/smux) ala DNSTT:
 * config DNSTT: Version=2, MaxStreamBuffer=1MB, MaxFrameSize=32768.
 * Frame: ver(1) cmd(1) len uint16 LE sid uint32 LE | data.
 * cmd: SYN=0 FIN=1 PSH=2 NOP=3 UPD=4 (UPD data: consumed u32 LE, window u32 LE).
 * Model thread: satu thread pompa membaca frame masuk & membagikannya
 * ke buffer tiap stream (meniru recvLoop Go); read/write aman dari
 * banyak thread. */
#define DNSTT_SMUX_MAX_STREAMS 32
typedef struct dnstt_smux_session dnstt_smux_session;
typedef struct dnstt_smux_stream dnstt_smux_stream;
dnstt_smux_session *dnstt_smux_client_new(const dnstt_io *io);
dnstt_smux_stream *dnstt_smux_open_stream(dnstt_smux_session *s); /* NULL = gagal */
/* Sisi server (Tahap 8): sesi yang menerima stream (SYN dari client). */
dnstt_smux_session *dnstt_smux_server_new(const dnstt_io *io);
/* Blokir sampai ada stream masuk; NULL bila sesi mati. */
dnstt_smux_stream *dnstt_smux_accept_stream(dnstt_smux_session *s);
/* Tulis semua byte (menghormati window peer). 0 = ok.
 * 0 berarti semua byte sudah DIANTREKAN (window dicadangkan) dan
 * akan dikirim thread penulis sesi — BUKAN sudah sampai di kabel.
 * Urutan byte per stream tetap terjaga (antrean FIFO). */
int dnstt_smux_write(dnstt_smux_stream *st, const uint8_t *buf, size_t len);
/* Seperti dnstt_smux_write, tapi TIDAK PERNAH menunggu: bila seluruh
 * buffer tidak muat di window peer + ruang antrean saat ini, langsung
 * return -1 TANPA mengirim satu byte pun (atomik per panggilan).
 * Dipakai jalur relay UDP dari thread pompa datagram: relay yang macet
 * (window/antrean penuh) tidak boleh menahan pompa — datagram itu
 * dibuang dan pompa lanjut (UDP best-effort). Beda dengan
 * dnstt_smux_write yang menunggu window/antrean kosong — pemakaian itu
 * benar untuk TCP (backpressure diinginkan), tapi mematikan pompa bila
 * dipakai untuk relay. 0 = seluruh buffer terantre, -1 = tidak ada
 * byte yang dikirim (kecuali bila malloc gagal di tengah jalan,
 * sebagian kecil frame bisa sudah terantre — sama seperti jalur
 * tulis biasa bila sesi mati di tengah jalan). */
int dnstt_smux_write_try_all(dnstt_smux_stream *st, const uint8_t *buf, size_t len);
/* Baca persis len byte kecuali FIN. Return jumlah byte (>=0), -1 error. */
long dnstt_smux_read(dnstt_smux_stream *st, uint8_t *buf, size_t len);
/* Baca sebagiannya: menunggu >=1 byte atau FIN. Return >0 byte,
 * 0 = FIN/EOF, -1 error. Cocok untuk loop forwarding. */
long dnstt_smux_read_some(dnstt_smux_stream *st, uint8_t *buf, size_t cap);
/* Sama, tapi dibatasi timeout_ms. Return >0 byte, 0 = FIN/EOF,
 * -1 error/sesi mati, -2 = timeout (belum ada byte). Dipakai server
 * untuk mengintip byte pertama stream pertama (penanda relay UDP)
 * tanpa menggantung selamanya bila client tak mengirim apa-apa. */
long dnstt_smux_read_some_timeout(dnstt_smux_stream *st, uint8_t *buf, size_t cap, int timeout_ms);
int dnstt_smux_close_stream(dnstt_smux_stream *st); /* kirim FIN */
uint32_t dnstt_smux_stream_id(const dnstt_smux_stream *st);
void dnstt_smux_session_free(dnstt_smux_session *s);
#endif
