#!/usr/bin/env python3
"""Guard statis regresi lapangan PR #8 (2026-12-16): reconnect loop
+ log tidak muncul di Galaxy A51, AAAA manual by.U.

Yang dijaga:
- Listener log digabung 250 ms (installLogListener dipakai
  onCreate + onResume), tampilan dibatasi ekor 20 rb char,
  baris bukti hidup. Saklar log dihormati: tombol konek tidak
  menyalakan lagi log yang dimatikan user (Daniel 2026-12-16).
- Kegagalan ping hanya dihitung saat isConnected (bukan selama
  handshake/retry) dan ping tidak tumpang tindih.
- Watchdog menerima data Enet segar sebagai bukti hidup.
- START duplikat saat koneksi sehat ditolak dengan log, START
  saat macet/retry tetap mulai ulang (fix Daniel dipertahankan).

Jalankan: python3 tests/check_reconnect_log.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAIN = (ROOT / "android/app/src/main/java/com/embengdns/v3/MainActivity.kt").read_text()
SVC = (ROOT / "android/app/src/main/java/com/embengdns/v3/EmbengVpnService.kt").read_text()

CHECKS = [
    ("listener log gabungan 250ms", "logFlushScheduled" in MAIN and "}, 250)" in MAIN),
    ("installLogListener onCreate+onResume", MAIN.count("installLogListener()") >= 3),
    ("tampilan log ekor 20rb", "full.length > 20000" in MAIN),
    ("baris bukti hidup log", "EmbengDNS siap. Ketuk SAMBUNGKAN." in MAIN),
    ("konek tidak memaksa log nyala",
     'putBoolean("log_enabled", true)' not in MAIN
     and MAIN.count("TunnelLog.enabled = true") == 1  # hanya reset pengaturan
     and 'TunnelLog.add("Menyambung…")' in MAIN),
    ("ping hanya dihitung saat terhubung",
     "} else if (!EmbengVpnService.isConnected) {" in MAIN),
    ("ping anti tumpang tindih", "pingInFlight.compareAndSet" in MAIN),
    ("watchdog bukti Enet segar",
     "System.currentTimeMillis() - lastEnetRxMs < 15_000" in SVC),
    ("watchdog log alasan gagal", "Cek watchdog gagal" in SVC),
    ("START duplikat sehat ditolak berlog",
     "running && isConnected" in SVC and "START duplikat diabaikan" in SVC),
    ("START macet tetap mulai ulang", "Mulai ulang sambungan…" in SVC),
    ("log percobaan reconnect", "Percobaan ${attempt + 1}" in SVC),
    ("flush log via Handler utama (bukan tvLog.postDelayed)",
     "logFlushHandler.postDelayed" in MAIN and "tvLog.postDelayed({" not in MAIN),
    ("baris diagnostik render langsung di tvLog",
     "log siap. Ketuk SAMBUNGKAN." in MAIN),
    ("onResume tidak menimpa enabled dari pref",
     MAIN.count('getBoolean("log_enabled"') == 1),
    ("pref log hanya dari saklar/reset",
     'putBoolean("log_enabled", isChecked)' in MAIN
     and 'putBoolean("log_enabled", TunnelLog.enabled)' in MAIN),
]

def main():
    failed = [name for name, ok in CHECKS if not ok]
    for name, ok in CHECKS:
        print(("OK  " if ok else "FAIL"), name)
    if failed:
        print(f"\n{len(failed)} cek gagal")
        return 1
    print("\nsemua cek lolos")
    return 0

if __name__ == "__main__":
    sys.exit(main())
