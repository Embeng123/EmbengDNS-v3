# Deploy server EmbengDNS di VPS

File di folder ini (salin ke `/root/slowdns/`):

- `slowdns` — binary server (hasil build CI repo ini)
- `notrack.sh` — pasang/lepas aturan NOTRACK iptables buat UDP 53
- `slowdns.service` — unit systemd (pakai `notrack.sh` lewat hook)
- `slowdns.env.example` — contoh config, salin jadi `slowdns.env`

## Cara pasang

```sh
cp slowdns notrack.sh /root/slowdns/
cp slowdns.env.example /root/slowdns/slowdns.env   # lalu edit domain/upstream
cp slowdns.service /etc/systemd/system/slowdns.service
chmod 600 /root/slowdns/slowdns.env
systemctl daemon-reload
systemctl enable --now slowdns
```

Kunci server dibuat sekali: `/root/slowdns/slowdns -gen-key
-privkey-file /root/slowdns/server.key -pubkey-file /root/slowdns/server.pub`
(isinya tampil di log saat service jalan).

## NOTRACK itu apa

Paket DNS SlowDNS itu UDP pendek-pendek dengan jumlah banyak. Kalau lewat
conntrack kernel, balasan bisa ketahan atau dimasak NAT. `notrack.sh`
memasang dua aturan di tabel raw iptables (masuk + keluar) supaya paket
UDP 53 langsung lewat tanpa dilacak — balasan keluar bersih dari IP VPS.
Aturan dipasang saat service jalan, dicabut saat service berhenti.
Metode ini ditiru dari installer server SlowDNS lain (FILE_SERVER_SLOWDNS).
