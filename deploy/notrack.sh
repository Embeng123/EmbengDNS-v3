#!/usr/bin/env bash
# notrack.sh — pasang/lepas aturan NOTRACK iptables buat UDP 53 SlowDNS.
#
# Paket DNS SlowDNS itu UDP pendek-pendek dengan jumlah banyak. Kalau lewat
# conntrack kernel, balasan bisa ketahan/dimasak NAT. Aturan ini bikin paket
# UDP 53 (masuk dan keluar) langsung lewat tanpa dilacak conntrack, jadi
# balasan keluar bersih dari IP VPS.
#
# Pemakaian:
#   notrack.sh start 10.3.0.6,eth0 [IP,iface ...]
#   notrack.sh stop  10.3.0.6,eth0 [IP,iface ...]
# Tanpa binding = tidak ngapa-ngapain (aman bila SLOWDNS_DIRECT_BINDINGS kosong).
# Dipanggil systemd lewat ExecStartPre/ExecStopPost di slowdns.service.
set -euo pipefail

[ "$#" -ge 1 ] || { echo "Pemakaian: $0 start|stop [IP,iface ...]" >&2; exit 1; }
action="$1"; shift
case "$action" in start|stop) ;; *) echo "Aksi harus start atau stop" >&2; exit 1 ;; esac
[ "$#" -ge 1 ] || exit 0

for binding in "$@"; do
	ip="${binding%%,*}"; iface="${binding#*,}"
	tool=iptables; [[ "$ip" == *:* ]] && tool=ip6tables
	if [ "$action" = start ]; then
		"$tool" -w 5 -t raw -C PREROUTING -i "$iface" -d "$ip" -p udp --dport 53 \
			-m comment --comment slowdns-direct -j CT --notrack 2>/dev/null || \
		"$tool" -w 5 -t raw -I PREROUTING 1 -i "$iface" -d "$ip" -p udp --dport 53 \
			-m comment --comment slowdns-direct -j CT --notrack
		"$tool" -w 5 -t raw -C OUTPUT -s "$ip" -p udp --sport 53 \
			-m comment --comment slowdns-direct -j CT --notrack 2>/dev/null || \
		"$tool" -w 5 -t raw -I OUTPUT 1 -s "$ip" -p udp --sport 53 \
			-m comment --comment slowdns-direct -j CT --notrack
	else
		"$tool" -w 5 -t raw -D PREROUTING -i "$iface" -d "$ip" -p udp --dport 53 \
			-m comment --comment slowdns-direct -j CT --notrack 2>/dev/null || true
		"$tool" -w 5 -t raw -D OUTPUT -s "$ip" -p udp --sport 53 \
			-m comment --comment slowdns-direct -j CT --notrack 2>/dev/null || true
	fi
done
