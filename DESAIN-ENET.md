# Desain Mesin Baru EmbengDNS: ENet + Noise_NK + Pacer Adaptif

Keputusan Paulina 2026-12-15: TCP pakai ENet + Noise_NK + adaptive
token-bucket pacer; **UDP aplikasi tetap datagram murni** (.d0. v2,
tanpa bungkus). Tujuan: ngalahin Slipstream (QUIC+TLS di DNS)
dengan yang lebih ringan — Noise lebih kecil dari TLS, UDP tanpa
overhead QUIC.

Status: desain + prototipe lokal. Belum commit/push/deploy.

## Arsitektur

```
TCP aplikasi ─> kanal andal ENet ─> Noise_NK ─> pacer QPS ─> query DNS ─> VPS
UDP aplikasi ─> datagram murni .d0. ─> Noise sesi ─> pacer QPS ─> query DNS ─> VPS
```

Yang TIDAK berubah: query DNS/QTYPE/EDNS, delegasi NS, datagram UDP
murni + fallback relay, SOCKS5 built-in server, pubkey/akun, UI.
Yang berubah: KCP+smux (TCP) diganti kanal ENet; throttle bawaan
ENet (`enet_protocol_update_throttle`) dimatikan, diganti pacer.

## KCP sekarang vs ENet

| | KCP v2 (sekarang) | ENet + pacer |
|---|---|---|
| Header/paket | 24 B | ~12–16 B (channel+seq+ack) |
| Congestion | nc=1 (mati), jendela 512 tetap | pacer adaptif QPS (AIMD loss+RTT) |
| Retransmit | fast resend 2, nodelay 1 | ACK selektif ENet + RTO adaptif |
| Multiplex | smux di atas KCP | kanal ENet per aliran |
| Ukuran kode | ikcp.c ~56 KB sumber | ENet ~7 file, MIT, sekelas |
| Perilaku lossy | tembak terus, antrean/drop = plafon ~1 Mbps by.U | laju diratakan, mundur saat ditahan operator |

Kunci kecepatan bukan ENet-nya sendiri, tapi pacer: query DNS
keluar rata (burst 4) dan QPS menyesuaikan, jadi resolver operator
tidak kena ledakan query yang memicu throttle/drop. Brutal CC
(Hysteria) sengaja TIDAK dipakai — di DNS operator itu mengundang
rate-limit.

Pacer prototipe (`src/pacer.c`, teruji simulasi):
- mulai 20 QPS, lantai 5, plafon per operator (by.U ~60 awal)
- bersih: +5%+1 QPS tiap 500 ms; loss >10% atau RTT bloat >3x: potong 30%
- simulasi: bersih 20→45 QPS, lossy 45→15,5 QPS, burst tertahan 4

## Ukuran

- APK: ENet C kecil, ganti KCP+smux → perkiraan tetap ~1,7 MB
  (selisih <50 KB). Noise tetap.
- Server: satu binary tetap, selisih sekelas. Lisensi ENet MIT —
  bersih buat share, beda dengan Kwik LGPL di v3.

## Risiko jujur

1. ENet dirancang buat game UDP, bukan pipa DNS super kecil
   (MTU query ~130–188 B). Fragmentasi ENet harus diuji di MTU itu.
2. Kecepatan belum terbukti di by.U — bottleneck resolver bisa
   tetap plafon; pacer membantu stabilitas dulu, kecepatan bonus.
3. Kanal per aliran TCP: ratusan aliran = ratusan kanal; batas
   kanal ENet per peer perlu dinaikkan/dipetakan stream-id.
4. ACK ENet makan query balasan; di QTYPE AAAA downlink kecil,
   ACK harus ditumpuk (coalescing) seperti KCP sekarang.
5. Migrasi protokol = APK+server harus pasangan; akun lama putus
   bila server diganti total (lihat migrasi).

## Migrasi bertahap (akun lama tidak putus)

1. **Server dwi-protokol**: binary baru terima KCP lama DAN ENet
   baru, dibedakan penanda paket (mis. `.e0.` vs format lama).
   Pubkey sama, link akun sama.
2. **APK v4 prototipe** (repo/paket terpisah, bisa berdampingan
   v2): ENet+pacer, fallback otomatis ke KCP bila handshake ENet
   gagal 2x.
3. Tes lapangan by.U AAAA+Auto vs v2 #152: download, ping,
   putus-sambung, Speedtest upload. XL via teman: CAA/URI.
4. Bila menang: jadikan default, KCP tetap di server 1–2 rilis
   buat APK lama teman, baru pensiun.
5. Rollback: binary server lama + APK v2 tetap ada; pubkey tidak
   dirotasi selama migrasi.

## Prototipe di staging ini

- `src/pacer.h/.c` — pacer adaptif, jadi, teruji.
- `src/enet_channel.h` — kontrak API kanal (diisi ENet asli saat
  integrasi; vendoring ENet MIT belum dilakukan).
- `tests/test_pacer.c` — simulasi bersih/lossy, LULUS (gcc host).

Basis repo: v3 (keputusan Paulina, edit sekalian di v3 + binary server disiapkan). Langkah berikutnya perlu izin Paulina: vendoring ENet + integrasi
di repo v4 baru, APK+server pasangan, tes by.U.
