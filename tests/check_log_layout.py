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
- tvLog LANGSUNG anak kartu (tanpa ScrollView — screenshot
  2026-12-16 05:57 area ScrollView tidak ter-gambar, header
  melayang di tengah kartu), 0dp + bobot 1, minHeight >= 140dp,
  teks diagnostik XML, gravity kartu "top", label tvLogVersion.
- Kontras tvLog vs inset bg_log >= 4.5:1 terang DAN gelap.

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

    if find_by_id(root, "scrollContent") is not None:
        errors.append("scrollContent/ScrollView tidak boleh ada lagi")
    if attr(card, "gravity") != "top":
        errors.append('layoutLog harus gravity="top" (header dipaku atas)')
    if header is not None and find_by_id(header, "tvLogVersion") is None:
        errors.append("tvLogVersion harus di header (bukti versi/geometri)")

    tv_log = find_by_id(root, "tvLog")
    if tv_log is None:
        errors.append("tvLog tidak ditemukan")
    else:
        if tv_log not in list(card):
            errors.append("tvLog harus anak langsung kartu log")
        elif list(card).index(tv_log) != 1:
            errors.append("tvLog harus anak kedua kartu (sesudah header)")
        if attr(tv_log, "layout_height") != "0dp" or attr(tv_log, "layout_weight") != "1":
            errors.append("tvLog harus 0dp + bobot 1")
        if attr(tv_log, "visibility") not in (None, "visible"):
            errors.append("tvLog harus visible")
        if dp_value(tv_log, "minHeight") < 140:
            errors.append("tvLog harus minHeight >= 140dp")
        if "log siap" not in (attr(tv_log, "text") or ""):
            errors.append("tvLog harus punya teks awal diagnostik di XML")
        if attr(tv_log, "textColor") != "@color/embeng_text_primary":
            errors.append("tvLog harus textColor embeng_text_primary")

    def colors(path):
        out = {}
        for el in ET.parse(path).getroot():
            if el.tag == "color":
                out[el.get("name")] = (el.text or "").strip()
        return out

    def lum(hexcolor):
        h = hexcolor.lstrip("#")
        if len(h) == 8:
            h = h[2:]
        rgb = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
        rgb = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
               for c in rgb]
        return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]

    res = LAYOUT.parent.parent
    for folder in ("values", "values-night"):
        cols = colors(res / folder / "colors.xml")
        fg = cols.get("embeng_text_primary", "")
        bg = cols.get("embeng_surface_inset", "")
        if not fg or not bg:
            errors.append(f"{folder}: warna log tidak lengkap")
            continue
        ratio = (max(lum(fg), lum(bg)) + 0.05) / (min(lum(fg), lum(bg)) + 0.05)
        if ratio < 4.5:
            errors.append(f"{folder}: kontras log {ratio:.2f}:1 < 4.5:1")

    for el in root.iter():
        text = (attr(el, "text") or "").strip().lower()
        if text in ("lengkap", "salin") or "pacer" in text:
            errors.append(f"teks terlarang di UI: {text!r}")

    if errors:
        for e in errors:
            print(f"GAGAL: {e}")
        return 1
    print("OK: kartu log terjamin terlihat (tanpa ScrollView, header atas, kontras terang+gelap).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
