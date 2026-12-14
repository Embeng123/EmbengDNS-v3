# Desain PSK v3 — Static PSK + ChaCha20-Poly1305 ganti Noise NK

Keputusan Paulina 2026-12-15: Noise diganti Static PSK +
ChaCha20-Poly1305. Forward secrecy dilepas sadar (rekaman tunnel
lama bisa dibuka bila PSK bocor — diterima). Untungnya: handshake
1 RTT 2 pesan kecil (Noise NK juga 2 pesan tapi bawa ephemeral
25519 + DH), tidak ada DH sama sekali, kode jauh lebih kecil, dan
nanti modul handshakestate/dh noise-c bisa dibuang dari Makefile
(APK + binary server menyusut; tahap ini belum dibuang).

## Kunci dari link

- PSK 32 byte = hex 64 char di link `embeng://<hex>@host:53?domain=...`.
  Label UI sekarang "Kunci (PSK)"; format link tidak berubah, link
  lama tetap terbaca.
- Bedanya sekarang hex itu RAHASIA: pemegang link bisa menyamar
  jadi server (MITM ke teman) dan jadi client. Dulu pubkey boleh
  tersebar. Praktiknya link memang sudah dibagikan sebagai akun
  bersama ke teman Telegram; mitigasi tetap sama: rotasi kunci
  membunuh link lama.
- Server: satu file PSK hex 64 char menggantikan pasangan
  server.key/server.pub. `-gen-key` nanti menulis PSK acak +
  mencetak link-nya.

## Migrasi akun lama (tanpa ganti link)

1. Di VPS, tulis hex pubkey LAMA (yang ada di link teman) ke file
   PSK server baru. Privkey lama tidak dipakai lagi dan tidak bisa
   menurunkan PSK ini — nilai pubkey lama dipakai apa adanya
   sebagai PSK, sekali tulis manual.
2. Deploy server PSK + APK v3 PSK bersamaan (protokol kawat beda:
   APK Noise lama tidak bisa bicara ke server PSK dan sebaliknya).
   Selama masa transisi, server dwi-protokol (terima hello PSK
   maupun Noise, dibedakan dari panjang/isi pesan pertama) adalah
   opsi aman supaya teman yang belum update tidak putus — belum
   diimplementasikan di staging ini, keputusan sebelum deploy.
3. Link lama, domain, QTYPE, resolver, Mode jalur, UDP Socket,
   EDNS: semua tetap.

## Protokol (src/dnstt_psk.c, teruji tests/test_psk.c)

- Framing sama persis jalur Noise: prefix u16 BE, plaintext
  <=4096/pesan, tag 16B. KCP/ENet/smux/datagram di atasnya utuh.
- Handshake: C->S salt_c 16B acak + proof AEAD; S->C salt_s 16B
  acak + proof AEAD kunci s2c. Kunci arah + kunci datagram
  HKDF-BLAKE2s(PSK||salt_c||salt_s, info beda per arah/datagram).
- Anti-replay: salt acak dua arah. Hello client rekaman yang
  diputar ulang: proof-nya memang valid (salt_c sama), tapi
  server menjawab salt_s BARU sehingga kunci sesi beda dari
  rekaman — data rekaman tidak terdekripsi, penyerang tanpa PSK
  tidak bisa membuat data valid. Jawaban server rekaman ke
  client juga gagal: salt_c client baru. Di tengah sesi nonce
  counter monoton per arah; frame replay gagal tag.
- PSK salah: server diam dan putus (tidak ada oracle), client
  gagal di proof server.
- UDP murni tetap datagram; kunci datagram sekarang turunan
  PSK+salt (info "embeng-dgram-v2"), bukan handshake hash Noise.
- AEAD ChaChaPoly dari noise-c yang sudah ada — nol library baru.

## Status

- Terpasang penuh ke jalur sesi (client + server), UI label
  Kunci (PSK), flag mesin `-psk`/`-psk-file`, server `-gen-key`
  menulis file PSK (0400). Pubkey/privkey tidak ada lagi di
  UI/sistem; sisa kata "pubkey" hanya fallback baca data lama
  (prefs/JSON/label tempel) supaya akun tersimpan tidak hilang.
- Modul Noise NK dibuang: `dnstt_noise.c/.h` + tes noise dihapus,
  NOISE_SRCS tinggal cipherstate/hashstate + backend hash/cipher
  yang dibutuhkan ChaChaPoly/HKDF-BLAKE2s.
- APK PSK + server PSK harus naik bersamaan (protokol kawat beda
  dari Noise); server dwi-protokol tidak dibuat.
