#!/usr/bin/env python3
"""Sanity check struktur kartu log di activity_main.xml.

Riwayat (Galaxy A51): log tidak muncul pada PR #8/#9 (kartu
RelativeLayout PR #6) dan tetap tidak muncul pada PR #10
(LinearLayout, area tengah wrap_content + kartu bobot 1,
termasuk baris diagnostik yang ditulis langsung ke tvLog).
Screenshot PR #14: kartu 279dp log 0dp; PR #15: kartu 901dp
memenuhi layar, tombol konek hilang. Struktur dikembalikan
build 7dc3432 (PR #16), tapi log tetap kosong. Build
diagnostik PR #17 (v0.1.90) membuktikan penyebabnya: label
"kartu 265dp header@12dp scroll@261/0dp log 119dp teks 45",
latar merah muda header memenuhi seluruh kartu. Header
wrap_content membengkak 241dp karena View spacer pengganti
tombol SALIN memakai layout_height wrap_content — plain View
mengukur dirinya setinggi ruang AT_MOST yang tersedia —
mendorong ScrollView ke tinggi 0 di dasar kartu. Fix: tinggi
header dikunci 48dp, spacer dibuang (label versi 0dp+bobot 1
satu baris), warna diagnostik dikembalikan normal.

Struktur yang dijaga di sini (kartu DIJAMIN terlihat):
- Root FrameLayout; kolom utama LinearLayout vertikal
  match_parent (BUKAN ScrollView — anak berbobot kolaps di
  dalam ScrollView).
- Urutan anak kolom utama: header, layoutCenter, layoutLog,
  tvCopyright (footer di bawah kartu, tidak menimpa).
- layoutCenter 0dp + bobot 2; layoutLog 0dp + bobot 1
  (kartu ~sepertiga layar, tombol konek tetap terlihat).
- Header (layoutLogHeader) anak pertama kartu, tinggi dikunci
  48dp tanpa bobot/latar diagnostik, berisi swLog +
  tvLogVersion (0dp+bobot 1, satu baris) + btnClearLog, tanpa
  SALIN/"lengkap"/"pacer" dan tanpa View spacer wrap_content
  (penyebab header membengkak, PR #17).
- scrollContent ScrollView anak kedua kartu, 0dp + bobot 1,
  fillViewport; tvLog di dalamnya wrap_content, minHeight
  120dp, selectable, teks diagnostik XML.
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
            errors.append("layoutCenter harus 0dp + bobot 2 (struktur 7dc3432)")

    if card is None:
        card = root
    else:
        if card.tag != "LinearLayout":
            errors.append(f"layoutLog harus LinearLayout, bukan {card.tag}")
        if attr(card, "orientation") != "vertical":
            errors.append("layoutLog harus orientation vertical")
        if attr(card, "layout_height") != "0dp" or attr(card, "layout_weight") != "1":
            errors.append("layoutLog harus 0dp + bobot 1 (struktur 7dc3432)")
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
        # PR #17: header wrap_content membengkak 241dp memenuhi
        # kartu; tinggi harus dikunci eksplisit.
        if attr(header, "layout_height") != "48dp":
            errors.append("header log harus layout_height 48dp (dikunci)")
        if attr(header, "background") is not None:
            errors.append("header log tidak boleh punya latar diagnostik")
        for child in header:
            # Plain View spacer layout_height wrap_content =
            # penyebab pasti header membengkak (View mengukur
            # dirinya setinggi ruang AT_MOST). Dilarang di header.
            if child.tag == "View":
                errors.append("header log tidak boleh berisi View spacer")
        for vid in ("swLog", "btnClearLog"):
            if find_by_id(header, vid) is None:
                errors.append(f"{vid} harus di dalam header log")
        if find_by_id(header, "btnCopyLog") is not None:
            errors.append("btnCopyLog/SALIN tidak boleh ada (salin = tekan lama)")
        label = find_by_id(header, "tvLogVersion")
        if label is not None:
            if attr(label, "layout_width") != "0dp" \
                    or attr(label, "layout_weight") != "1":
                errors.append("tvLogVersion harus 0dp + bobot 1 (pengganti spacer)")
            if attr(label, "maxLines") != "1":
                errors.append("tvLogVersion harus maxLines 1 (label panjang tidak membungkus)")

    scroll = find_by_id(root, "scrollContent")
    if scroll is None:
        errors.append("scrollContent harus ada (struktur 7dc3432)")
    else:
        if scroll.tag != "ScrollView":
            errors.append("scrollContent harus ScrollView")
        if scroll not in list(card) or list(card).index(scroll) != 1:
            errors.append("scrollContent harus anak kedua kartu")
        if attr(scroll, "layout_height") != "0dp" or attr(scroll, "layout_weight") != "1":
            errors.append("scrollContent harus 0dp + bobot 1")
        if attr(scroll, "fillViewport") != "true":
            errors.append("scrollContent harus fillViewport=true")
        if attr(scroll, "background") is not None:
            errors.append("scrollContent tidak boleh punya latar diagnostik")
    if header is not None and find_by_id(header, "tvLogVersion") is None:
        errors.append("tvLogVersion harus di header (bukti versi/geometri)")

    tv_log = find_by_id(root, "tvLog")
    if tv_log is None:
        errors.append("tvLog tidak ditemukan")
    else:
        if scroll is not None and tv_log not in list(scroll):
            errors.append("tvLog harus di dalam scrollContent")
        if attr(tv_log, "layout_height") != "wrap_content":
            errors.append("tvLog harus wrap_content (struktur 7dc3432)")
        if attr(tv_log, "visibility") not in (None, "visible"):
            errors.append("tvLog harus visible")
        if dp_value(tv_log, "minHeight") < 120:
            errors.append("tvLog harus minHeight >= 120dp")
        if attr(tv_log, "textIsSelectable") != "true":
            errors.append("tvLog harus textIsSelectable=true")
        if "log siap" not in (attr(tv_log, "text") or ""):
            errors.append("tvLog harus punya teks awal diagnostik di XML")
        # Warna diagnostik PR #17 sudah dicabut: kembali normal.
        if attr(tv_log, "textColor") != "@color/embeng_text_secondary":
            errors.append("tvLog harus textColor embeng_text_secondary")
        if attr(tv_log, "background") != "@drawable/bg_log":
            errors.append("tvLog harus background @drawable/bg_log")
        if attr(tv_log, "textSize") != "11sp":
            errors.append("tvLog harus textSize 11sp")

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
        fg = cols.get("embeng_text_secondary", "")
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
    print("OK: struktur log terbukti 7dc3432 (center bobot 2, kartu bobot 1, ScrollView+tvLog, kontras terang+gelap).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
