# ENet + pacer penuh (v3, 2026-12-15)

Keputusan Paulina: TCP pakai ENet + adaptive pacer, UDP aplikasi
tetap datagram murni, PSK tetap. KCP + smux dibuang.

## Lapisan

- TCP: satu kanal ENet reliable-ordered per aliran (maks 64).
  Fallback relay UDP = satu aliran TCP biasa di kanal ENet.
- UDP aplikasi: TIDAK lewat ENet. Tetap datagram murni .d0.
  seperti sebelumnya, termasuk fallback per-tujuan ke relay.
- PSK: handshake salt dua arah + proof (sama), dibawa paket DNS.
  Tiap paket ENet dienkripsi ChaCha20-Poly1305 per paket, nonce
  counter ikut dikirim + jendela replay 1024 (paket DNS bisa
  hilang/acak urutan, counter stream tidak bisa dipakai).
- Wire per query: conv(4) + tipe(1: H=handshake, E=ENet) + len(2) + body.
  Sesi server dikunci CID+conv seperti dulu.
- Socket ENet virtual (src/enet_vsock.c): tidak ada UDP asli,
  paket ENet masuk query DNS / antrean downstream server.
- Pacer token bucket adaptif (src/pacer.c) menggerbang paket
  data keluar; AIMD dari loss+RTT query DNS dan RTT/loss ENet.
  Bukan Brutal. Client mulai 80 QPS, plafon 240 x pengali -w
  (1/2/4, label UI Pacer). Server mulai 240, plafon 1920.
  Window/bandwidth ENet mengikuti pacer supaya antrean tidak
  meledakkan RTO. Extra poll (dipicu jawaban data) bebas pacer
  karena self-clocking; poll timer digerbang.

## Kompatibilitas

Protokol kawat berubah total: APK ENet hanya bisa ke server
ENet, APK lama (KCP/smux) tidak bisa ke server ENet. Link akun
tidak berubah (hex PSK sama, auth=psk). Deploy APK + server
harus bersamaan.

## Perbaikan handshake 2026-12-15 (lapangan: tidak mau konek)

Log server: satu sesi hidup, sesi lain `handshake/enet gagal`
beruntun tiap 15 dtk. Penyebab: deadline handshake server
15 dtk vs client 60 dtk; sesudah PSK lolos client berhenti
mengirim hello, jadi sesi server yang mati/dibuat ulang di
tengah connect menunggu hello yang tidak pernah datang dan
menolak semua paket 'E' berkunci lama — siklus gagal permanen.
Perbaikan: hello/reply diulang tiap 1 dtk sampai ENet
terhubung; salt lawan beda = turunkan ulang kunci + reset
counter/replay (PSK disimpan di state sesi, di-nol-kan saat
bebas); deadline server 65 dtk selaras client; pacer tidak
menggerbang paket/poll sebelum terhubung; umpan loss/RTT
pacer dari query diperbaiki (denominator salah + umur FIFO
bukan RTT).

## Batas jujur

- Belum tes lapangan operator. Kecepatan by.U/XL/ilped belum
  terbukti; pacer bisa jadi plafon baru bila QPS operator
  ternyata lebih longgar (pengali -w menaikkan plafon).
- MTU ENet kecil (~155 byte di domain sekarang): overhead
  header per paket lebih besar dari KCP coalescing downstream.
  Downstream tetap dibundel banyak paket per respons DNS.
- Kanal 64 aliran bersamaan per sesi (2 sesi paralel = 128).
