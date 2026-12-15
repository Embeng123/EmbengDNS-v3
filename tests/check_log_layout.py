#!/usr/bin/env python3
"""Sanity check struktur kartu log di activity_main.xml.

Riwayat (Galaxy A51): screenshot header terpusat 2026-12-15
ternyata APK lama yang gagal terpasang (signing berubah tiap
build, PR #7) — bukan bukti struktur LinearLayout kolaps.
Struktur LinearLayout (header anak pertama + ScrollView bobot 1)
TERBUKTI me-render log di build Daniel 7dc3432. Kartu
RelativeLayout PR #6 baru benar-benar terpasang di PR #8/#9 dan
log tetap tidak muncul, jadi kartu dikembalikan ke LinearLayout.

Struktur yang dijaga di sini:
- layoutLog adalah LinearLayout vertikal berbobot 1 di kolom
  utama (area tengah wrap_content, kartu mengisi sisa ruang).
- Header (layoutLogHeader) anak pertama kartu, berisi swLog +
  btnClearLog.
- scrollContent tinggi 0dp + layout_weight 1, berisi tvLog
  yang visible.

Jalankan: python3 tests/check_log_layout.py
"""
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

NS = "{http://schemas.android.com/apk/res/android}"
LAYOUT = (
    Path(__file__).resolve().parent.parent
    / "android/app/src/main/res/layout/activity_main.xml"
)


def attr(el, name):
    return el.get(NS + name)


def find_by_id(root, view_id):
    for el in root.iter():
        if attr(el, "id") in (f"@+id/{view_id}", f"@id/{view_id}"):
            return el
    return None


def main():
    root = ET.parse(LAYOUT).getroot()
    errors = []

    card = find_by_id(root, "layoutLog")
    if card is None:
        errors.append("layoutLog tidak ditemukan")
        card = root
    elif card.tag != "LinearLayout":
        errors.append(f"layoutLog harus LinearLayout, bukan {card.tag}")
    if attr(card, "orientation") != "vertical":
        errors.append("layoutLog harus orientation vertical")
    if attr(card, "layout_weight") != "1":
        errors.append("layoutLog harus layout_weight 1 (mengisi sisa ruang)")

    header = find_by_id(root, "layoutLogHeader")
    if header is None:
        errors.append("layoutLogHeader tidak ditemukan")
    else:
        if list(card)[0] is not header:
            errors.append("header log harus anak pertama kartu")
        if attr(header, "layout_weight") is not None:
            errors.append("header log tidak boleh punya layout_weight")
        for vid in ("swLog", "btnClearLog"):
            if find_by_id(header, vid) is None:
                errors.append(f"{vid} harus di dalam header log")

    scroll = find_by_id(root, "scrollContent")
    if scroll is None:
        errors.append("scrollContent tidak ditemukan")
    else:
        if attr(scroll, "layout_height") != "0dp":
            errors.append("scrollContent harus layout_height 0dp")
        if attr(scroll, "layout_weight") != "1":
            errors.append("scrollContent harus layout_weight 1")
        if attr(scroll, "visibility") not in (None, "visible"):
            errors.append("scrollContent harus visible")

    tv_log = find_by_id(root, "tvLog")
    if tv_log is None:
        errors.append("tvLog tidak ditemukan")
    elif attr(tv_log, "visibility") not in (None, "visible"):
        errors.append("tvLog harus visible")

    if errors:
        for e in errors:
            print(f"GAGAL: {e}")
        return 1
    print("OK: struktur kartu log benar (LinearLayout, header pertama, area gulir bobot 1).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
