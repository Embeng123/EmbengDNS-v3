# Deploy server EmbengDNS di VPS

Artefak CI server bernama `embengdns-server`. Di VPS binary itu
dipasang dengan nama `slowdns` di `/root/slowdns/`, bersama:

- `notrack.sh` — pasang/lepas aturan NOTRACK iptables buat UDP 53
- `slowdns.service` — unit systemd (pakai `notrack.sh` lewat hook)
- `slowdns.env.example` — contoh config, salin jadi `slowdns.env`

## Cara pasang

```sh
mkdir -p /root/slowdns
cp embengdns-server /root/slowdns/slowdns
chmod +x /root/slowdns/slowdns
cp notrack.sh /root/slowdns/
cp slowdns.env.example /root/slowdns/slowdns.env   # lalu edit domain/upstream
cp slowdns.service /etc/systemd/system/slowdns.service
chmod 600 /root/slowdns/slowdns.env
systemctl daemon-reload
systemctl enable --now slowdns
```

Mode server bawaan sekarang `auto` (mengikuti QTYPE client);
contoh env tetap menuliskannya eksplisit.

Kunci (PSK) dibuat sekali: `/root/slowdns/slowdns -gen-key
-psk-file /root/slowdns/server.psk` — hex yang tercetak dimasukkan
ke link akun sebagai Kunci (PSK). PSK rahasia, jangan disebar
selain lewat link akun. Migrasi dari pubkey lama: tulis hex pubkey
lama ke `server.psk`, link lama langsung jalan.

## NOTRACK itu apa

Paket DNS SlowDNS itu UDP pendek-pendek dengan jumlah banyak. Kalau lewat
conntrack kernel, balasan bisa ketahan atau dimasak NAT. `notrack.sh`
memasang dua aturan di tabel raw iptables (masuk + keluar) supaya paket
UDP 53 langsung lewat tanpa dilacak — balasan keluar bersih dari IP VPS.
Aturan dipasang saat service jalan, dicabut saat service berhenti.
Metode ini ditiru dari installer server SlowDNS lain (FILE_SERVER_SLOWDNS).

## Untuk yang baru pertama kali pasang (self-host)

Prasyarat: VPS Linux + domain yang DNS-nya bisa kamu edit.
Server ini mendengarkan UDP 53 dan menjawab query untuk satu
subdomain khusus, misalnya `ns.contoh.com`. Di panel DNS domain
`contoh.com` buat DUA record:

- `A`    `ns`  -> IP publik VPS
- `NS`   `ns`  -> `ns.contoh.com` (delegasi: tanpa record NS ini
  resolver publik tidak akan meneruskan query ke VPS kamu,
  record A saja TIDAK cukup)

Urutan pasang yang benar (kunci dibuat SEBELUM service dinyalakan,
kalau tidak service gagal start karena file PSK belum ada):

```sh
mkdir -p /root/slowdns
cp embengdns-server /root/slowdns/slowdns && chmod +x /root/slowdns/slowdns
/root/slowdns/slowdns -gen-key -psk-file /root/slowdns/server.psk
# hex 64 karakter yang tercetak = Kunci (PSK) untuk link akun di APK.
# Simpan baik-baik; siapa pun yang punya PSK + domain bisa memakai
# server ini. Satu server = satu PSK; ganti PSK = semua link lama mati.
cp notrack.sh /root/slowdns/
cp slowdns.env.example /root/slowdns/slowdns.env
# edit slowdns.env: SLOWDNS_DOMAIN=ns.contoh.com (domain kamu)
chmod 600 /root/slowdns/slowdns.env /root/slowdns/server.psk
cp slowdns.service /etc/systemd/system/slowdns.service
systemctl daemon-reload
systemctl enable --now slowdns
systemctl status slowdns        # harus active (running)
journalctl -u slowdns -n 20     # cek log awal / error
ss -lunp | grep :53             # harus ada slowdns di UDP 53
```

Catatan:

- Firewall/security group VPS harus mengizinkan **UDP 53 masuk**
  dari internet. Port 53 juga tidak boleh dipakai program lain
  (mis. systemd-resolved); kalau bind gagal, log akan bilang
  `bind :53 gagal`.
- `SLOWDNS_UPSTREAM_ADDR=127.0.0.1:1080` adalah SOCKS5 bawaan
  server sendiri; biarkan begitu kecuali kamu punya proxy lain.
- Mode bawaan `auto`: server mengikuti jenis query client
  (TXT/AAAA/SPF/CAA/dll), jadi satu server melayani semua operator.
- Update binary: timpa `/root/slowdns/slowdns` dengan versi baru
  lalu `systemctl restart slowdns`. PSK dan domain tidak berubah,
  link akun lama tetap jalan. APK dan server versi beda tetap
  bisa nyambung selama format wire tidak berubah (lihat catatan
  rilis/PR bila ada perubahan yang memutus kompatibilitas).
- Server kecil (mis. 2 vCPU/2 GB) cukup untuk pemakaian sendiri/
  beberapa teman; batasnya biasanya operator/resolver, bukan VPS.
  Paket tanpa PSK yang benar ditolak sebelum sesi dibuat, dan
  jumlah sesi dibatasi, jadi UDP 53 yang terbuka ke internet
  tidak bisa dipakai orang asing untuk numpang lewat.
