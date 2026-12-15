#!/usr/bin/env python3
"""Sanity check struktur kartu log di activity_main.xml.

Regresi 2026-12-15 (Galaxy A51): kartu log LinearLayout berbobot
bersarang (kartu weight di kolom utama + ScrollView weight di
dalam kartu) membuat ScrollView kolaps ke tinggi nol dan baris
header terpusat vertikal — log tidak ter-render walau saklar nyala.

Struktur yang dijaga di sini:
- layoutLog adalah RelativeLayout (bukan LinearLayout berbobot).
- Header (layoutLogHeader) alignParentTop, berisi swLog +
  btnClearLog.
- scrollContent layout_below header + alignParentBottom,
  tanpa layout_weight, berisi tvLog yang visible.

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
    elif card.tag != "RelativeLayout":
        errors.append(f"layoutLog harus RelativeLayout, bukan {card.tag}")
    if attr(card, "orientation") is not None:
        errors.append("layoutLog tidak boleh punya orientation")

    header = find_by_id(root, "layoutLogHeader")
    if header is None:
        errors.append("layoutLogHeader tidak ditemukan")
    else:
        if attr(header, "layout_alignParentTop") != "true":
            errors.append("header log harus alignParentTop")
        if attr(header, "layout_weight") is not None:
            errors.append("header log tidak boleh punya layout_weight")
        for vid in ("swLog", "btnClearLog"):
            if find_by_id(header, vid) is None:
                errors.append(f"{vid} harus di dalam header log")

    scroll = find_by_id(root, "scrollContent")
    if scroll is None:
        errors.append("scrollContent tidak ditemukan")
    else:
        if attr(scroll, "layout_below") != "@id/layoutLogHeader":
            errors.append("scrollContent harus layout_below header log")
        if attr(scroll, "layout_alignParentBottom") != "true":
            errors.append("scrollContent harus alignParentBottom")
        if attr(scroll, "layout_weight") is not None:
            errors.append("scrollContent tidak boleh punya layout_weight")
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
    print("OK: struktur kartu log benar (header di atas, area gulir penuh).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
