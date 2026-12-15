#!/usr/bin/env python3
"""Sanity check struktur kartu log di activity_main.xml.

Riwayat (Galaxy A51): log tidak muncul pada PR #8/#9 (kartu
RelativeLayout PR #6) dan tetap tidak muncul pada PR #10
(LinearLayout, area tengah wrap_content + kartu bobot 1,
termasuk baris diagnostik yang ditulis langsung ke tvLog).
Satu-satunya geometri yang TERBUKTI me-render log di HP Daniel
adalah build 7dc3432 (2026-12-16 01:18): area tengah 0dp
bobot 2, kartu log 0dp bobot 1, tvLog minHeight 120dp.

Struktur yang dijaga di sini (kartu DIJAMIN terlihat):
- Root FrameLayout; kolom utama LinearLayout vertikal
  match_parent (BUKAN ScrollView — anak berbobot kolaps di
  dalam ScrollView).
- Urutan anak kolom utama: header, layoutCenter, layoutLog,
  tvCopyright (footer di bawah kartu, tidak menimpa).
- layoutCenter 0dp + bobot 2; layoutLog 0dp + bobot 1 +
  minHeight >= 180dp.
- Header (layoutLogHeader) anak pertama kartu, berisi swLog +
  btnClearLog, tanpa tombol SALIN / teks "lengkap"/"pacer".
- scrollContent 0dp + bobot 1, berisi tvLog visible dengan
  minHeight >= 120dp dan teks awal diagnostik langsung di XML.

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


def dp_value(el, name):
    raw = attr(el, name) or ""
    return int(raw[:-2]) if raw.endswith("dp") and raw[:-2].isdigit() else 0


def main():
    root = ET.parse(LAYOUT).getroot()
    errors = []

    if root.tag != "FrameLayout":
        errors.append(f"root harus FrameLayout, bukan {root.tag}")
    column = list(root)[0] if len(root) else root
    if column.tag != "LinearLayout" or attr(column, "orientation") != "vertical":
        errors.append("kolom utama harus LinearLayout vertikal (bukan ScrollView)")
    if attr(column, "layout_height") != "match_parent":
        errors.append("kolom utama harus layout_height match_parent")

    center = find_by_id(root, "layoutCenter")
    card = find_by_id(root, "layoutLog")
    footer = find_by_id(root, "tvCopyright")
    kids = list(column)
    for name, el in (("layoutCenter", center), ("layoutLog", card),
                     ("tvCopyright", footer)):
        if el is None:
            errors.append(f"{name} tidak ditemukan")
        elif el not in kids:
            errors.append(f"{name} harus anak langsung kolom utama")
    if center is not None and card is not None and footer is not None \
            and all(el in kids for el in (center, card, footer)):
        if not (kids.index(center) < kids.index(card) < kids.index(footer)):
            errors.append("urutan kolom harus layoutCenter < layoutLog < tvCopyright")

    if center is not None:
        if attr(center, "layout_height") != "0dp" or attr(center, "layout_weight") != "2":
            errors.append("layoutCenter harus 0dp + bobot 2 (geometri terbukti 7dc3432)")

    if card is None:
        card = root
    else:
        if card.tag != "LinearLayout":
            errors.append(f"layoutLog harus LinearLayout, bukan {card.tag}")
        if attr(card, "orientation") != "vertical":
            errors.append("layoutLog harus orientation vertical")
        if attr(card, "layout_height") != "0dp" or attr(card, "layout_weight") != "1":
            errors.append("layoutLog harus 0dp + bobot 1 (geometri terbukti 7dc3432)")
        if dp_value(card, "minHeight") < 180:
            errors.append("layoutLog harus minHeight >= 180dp (jaminan terlihat)")
        if attr(card, "visibility") not in (None, "visible"):
            errors.append("layoutLog harus visible")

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
        if find_by_id(header, "btnCopyLog") is not None:
            errors.append("btnCopyLog/SALIN tidak boleh ada (salin = tekan lama)")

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
    else:
        if attr(tv_log, "visibility") not in (None, "visible"):
            errors.append("tvLog harus visible")
        if dp_value(tv_log, "minHeight") < 120:
            errors.append("tvLog harus minHeight >= 120dp (geometri terbukti 7dc3432)")
        if "log siap" not in (attr(tv_log, "text") or ""):
            errors.append("tvLog harus punya teks awal diagnostik di XML")

    for el in root.iter():
        text = (attr(el, "text") or "").strip().lower()
        if text in ("lengkap", "salin") or "pacer" in text:
            errors.append(f"teks terlarang di UI: {text!r}")

    if errors:
        for e in errors:
            print(f"GAGAL: {e}")
        return 1
    print("OK: kartu log terjamin terlihat (bobot 2/1, minHeight, teks XML, footer di bawah).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
