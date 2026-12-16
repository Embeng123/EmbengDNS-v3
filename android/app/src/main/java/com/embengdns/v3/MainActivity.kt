package com.embengdns.v3

import android.content.ClipData
import android.content.res.ColorStateList
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.telephony.TelephonyManager
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.AutoCompleteTextView
import android.widget.Button
import android.widget.EditText
import android.widget.Filter
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch

/**
 * Layar utama — sengaja dibuat sangat sederhana (untuk pengguna awam):
 * tempel LINK AKUN sekali (format embeng://..., gaya link vless tapi
 * isinya akun SlowDNS + proxy), lalu tinggal pencet tombol SAMBUNGKAN.
 * Isian teknis tetap ada di panel Profiles yang dibuka lewat ikon
 * garis (☰) di kiri atas, gaya menu HC; layar utama tinggal log.
 * v2: TANPA SSH dan TANPA login proxy — inner protocol diganti proxy
 * SOCKS5 tanpa auth; akun v2 tidak pakai username/password (proxy di
 * VPS hanya listen di 127.0.0.1, gerbangnya kunci Noise terowongan).
 */
class MainActivity : AppCompatActivity() {
    private lateinit var tvStatus: TextView
    private lateinit var tvStatusDot: TextView
    private lateinit var btnConnect: Button
    private lateinit var ringConnect: View
    private lateinit var btnAddAccount: Button
    private lateinit var btnSaveProfile: Button
    private lateinit var etAccountName: EditText
    private lateinit var etDns: EditText
    private lateinit var etResolver: EditText
    private lateinit var etResolverManual: EditText
    private lateinit var layoutResolverManual: View
    private lateinit var etDomain: EditText
    private lateinit var etPsk: EditText
    private lateinit var etMode: EditText
    private lateinit var etEdns: EditText
    private lateinit var etJalur: EditText
    private lateinit var etModeJalur: EditText
    private lateinit var etJendela: EditText
    private lateinit var etOperator: EditText
    private lateinit var swPendamping: MaterialSwitch
    private lateinit var etDnsInternet: EditText
    private lateinit var etAppMode: EditText
    private lateinit var btnPickApps: Button
    private lateinit var tvAppSummary: TextView
    private lateinit var etDnsInternetMode: EditText
    private lateinit var layoutDnsInternetManual: View
    private lateinit var swAutoReconnect: MaterialSwitch
    private lateinit var etReconnectSpeed: EditText
    private lateinit var etPingInterval: EditText
    private lateinit var etPingFailLimit: EditText
    private lateinit var swLog: MaterialSwitch
    private lateinit var tvPing: TextView
    private lateinit var tvLog: TextView
    private lateinit var tvLogVersion: TextView
    private lateinit var scrollContent: android.widget.ScrollView
    // Flush log digabung (maks ~4x/detik): listener lama memasang
    // teks penuh (s.d. 100 rb char) ke UI thread TIAP baris mesin —
    // di jalur AAAA baris .h/.s datang rapat, UI thread tenggelam
    // setText+layout dan log tampak tidak muncul sama sekali
    // (lapangan PR #8, 2026-12-16). Build Daniel yang log-nya
    // muncul memakai penggabungan ini; salvage PR #8 membuangnya.
    @Volatile private var pendingLogText = ""
    @Volatile private var logFlushScheduled = false
    // Flush lewat Handler looper utama, BUKAN tvLog.postDelayed:
    // postDelayed pada view yang belum/tidak ter-attach masuk antrean
    // view dan baru jalan saat attach — bila kartu log gagal attach
    // normal, flush tidak pernah jalan dan log tampak kosong.
    private val logFlushHandler = Handler(Looper.getMainLooper())
    // Satu ping pada satu waktu: timeout ping 15 dtk > interval
    // bawaan 10 dtk, tanpa penjaga ini thread ping menumpuk dan
    // kegagalan yang sama terhitung berkali-kali.
    private val pingInFlight = java.util.concurrent.atomic.AtomicBoolean(false)
    private lateinit var btnClearLog: ImageButton
    private lateinit var layoutProfiles: LinearLayout
    private lateinit var btnMenu: Button
    private lateinit var btnCloseProfiles: Button
    private lateinit var panelProfiles: View
    private lateinit var scrimProfiles: View
    private var profilesOpen = false
    private lateinit var btnSettings: Button
    private lateinit var btnCloseSettings: Button
    private lateinit var panelSettings: View
    private lateinit var scrimSettings: View
    private var settingsOpen = false
    private var accounts = mutableListOf<Acct>()
    private val pingHandler = Handler(Looper.getMainLooper())
    private var pingRunnable: Runnable? = null
    private var pingFailures = 0
    private var lastDiag = ""
    // Sudahkah episode "ping gagal 9x" ini meminta sambung ulang?
    // Dicegah kirim flag berulang tiap 10 detik selama internet mati;
    // direset begitu ping berhasil lagi (episode baru).
    private var pingReconnectSent = false
    private var running = false
    private var pendingStart = false
    // Obat balapan onResume vs start service (fresh install): kapan
    // startTunnel terakhir dipanggil. onResume yang mendapati service
    // belum jalan TIDAK langsung me-reset tampilan bila start baru saja
    // diminta (<3 dtk) — service mungkin belum selesai onStartCommand.
    private var lastStartTunnelMs = 0L
    // Kapan STOP terakhir diminta (tombol PUTUSKAN / "Coba lagi"):
    // rekonsiliasi berkala jangan menempel lagi ke service yang baru
    // saja diminta berhenti (isRunning masih true sesaat).
    private var lastStopRequestMs = 0L
    // Rekonsiliasi berulang (tiap ~2 dtk selama resumed) — menutup
    // seluruh kelas desync "onResume kelewatan jendela", bukan cuma
    // balapan dialog izin.
    private val reconcileHandler = Handler(Looper.getMainLooper())
    private var reconcileRunnable: Runnable? = null
    private var accountName = ""
    // EDNS tampil sebagai pilihan dropdown di Profiles dan juga bisa
    // datang dari link akun (&edns=1232). "" = bawaan mesin 4096.
    // Nilai ini cerminan pilihan/akun aktif; disimpan di profil +
    // pref datar saat menyambung, mengikuti pola isian Profiles lain.
    private var ednsValue = ""
    // Socket UDP bersamaan tampil di Pengaturan sebagai pilihan
    // angka 1/2/4 dan juga bisa datang dari link akun.
    // ""/1 = bawaan, 2 dan 4 lebih ngebut.
    // Disimpan di profil + pref datar, mengikuti pola ednsValue.
    private var usocksValue = ""
    // Window tampil di Pengaturan sebagai pilihan
    // sederhana Standar (1x)/Cepat (2x)/Ngegas (4x) dan juga bisa
    // datang dari link akun. "" = Standar (bawaan, perilaku
    // sekarang), "cepat" dan "ngegas" pilihan di atasnya. Disimpan
    // per akun + pref datar, mengikuti pola usocksValue. Angka
    // pengali tampil di label pilihan, tapi tidak ikut nilai
    // tersimpan/link/log.
    private var windowValue = ""
    // Jumlah jalur bersamaan tampil di Pengaturan sebagai pilihan
    // 1-7 jalur bahasa sederhana. "" = 2 jalur (bawaan mesin,
    // perilaku sekarang), angka lain pilihan di sekitarnya;
    // nilai lama "sedang"/"agresif" dibaca 3/4 jalur. Disimpan
    // per akun + pref datar, mengikuti pola windowValue. Tidak
    // ikut link hasil bagikan.
    private var modeJalurValue = ""
    // Pilihan Operator di Profiles: "" = Otomatis (deteksi nama
    // operator SIM/jaringan saat menyambung), nilai lain = pilihan
    // manual yang menimpa deteksi. Saklar Query pendamping terpisah
    // dari dropdown: mati berarti query pendamping tidak dikirim,
    // apa pun pilihan operatornya. Keduanya disimpan per akun +
    // pref datar, mengikuti pola ednsValue/usocksValue. Tanpa
    // parameter link. Saklar bawaannya MATI; hanya pilihan eksplisit
    // yang sudah tersimpan yang dapat membuatnya nyala.
    private var operatorValue = ""
    private var pendampingValue = false
    // Whitelist aplikasi VPN (hemat bandwidth tunnel): "all" =
    // semua aplikasi masuk VPN (bawaan), "selected" = hanya paket
    // di allowedApps yang masuk VPN, sisanya internet biasa.
    // Disimpan GLOBAL di HP (bukan per akun, bukan ikut link):
    // pilihan aplikasi adalah urusan HP ini, ganti akun tidak
    // boleh mengosongkannya.
    private var appModeValue = "all"
    private val allowedApps = mutableSetOf<String>()
    // Pengaturan umum HP (bukan per akun, tidak ikut link bagikan):
    // sambung ulang otomatis dari cek ping, jeda sambung ulang di
    // service, seberapa sering ping dicek, dan batas cek gagal
    // sebelum sambung ulang. Bawaan = perilaku lama persis
    // (nyala, jeda standar 2-30 detik, ping tiap 10 detik,
    // 9 kali gagal). Disimpan global seperti whitelist aplikasi.
    private var autoReconnectValue = true
    private var reconnectSpeedValue = ""
    private var pingIntervalSec = 10
    private var pingFailLimit = 9

    // QTYPE ditampilkan sebagai nama DNS asli; yang disimpan &
    // dikirim ke mesin tetap kode teksnya. Dropdown: Otomatis,
    // AAAA, MX, SRV, HTTPS, OPENPGPKEY, TXT, CAA, CAA lama, URI, URI lama,
    // SPF, A. HTTPS/OPENPGPKEY bentuk ringan sekarang pilihan
    // manual juga. CAA/URI = bentuk raw ringan; "lama" = base32
    // sah-RFC untuk resolver yang membuang bentuk raw. SPF tetap
    // dipajang: ada operator yang hanya meloloskan SPF+CAA.
    // NULL turun dari dropdown tapi kode lama "null" tetap
    // terbaca dan tersimpan ulang apa adanya.
    // "" = Otomatis: trial TXT -> OPENPGPKEY -> HTTPS -> NULL ->
    // CAA -> URI -> NAPTR -> MX -> SRV -> PTR -> SPF -> DNSKEY, 7 detik/tipe, yang berhasil
    // diingat. A/AAAA manual saja (trial terlalu lama di jalur
    // yang hanya meloloskan A/AAAA).
    // Pemetaan profil/link lama tidak berubah arti: "1" tampil
    // "A", "2"/"ns" tampil "NS", "3".."6" tampil MD/MF/CNAME/SOA,
    // "atxt" tampil peringatan legacy, mode generik lain tampil
    // nama aslinya huruf besar.
    private val modeNames = arrayOf(
        "Otomatis", "AAAA", "NAPTR", "MX", "SRV", "PTR", "HTTPS", "OPENPGPKEY", "TXT",
        "CAA", "CAA lama", "URI", "URI lama", "SPF", "A"
    )
    private val modeCodes = arrayOf(
        "", "aaaa", "naptr", "mx", "srv", "ptr", "https", "openpgpkey", "txt",
        "caa", "caa-b32", "uri", "uri-b32", "spf", "a"
    )

    // Nama tampilan kode lama di luar dropdown (arti tetap sama).
    private val legacyModeNames = mapOf(
        "1" to "A", "2" to "NS", "ns" to "NS",
        "3" to "MD", "md" to "MD", "4" to "MF", "mf" to "MF",
        "5" to "CNAME", "cname" to "CNAME", "6" to "SOA", "soa" to "SOA",
        "null" to "NULL", "atxt" to "ATXT (lama, tidak disarankan)"
    )

    private fun modeCodeToDisplay(code: String): String {
        val c = code.trim().lowercase()
        if (c.isEmpty() || c == "auto") return modeNames[0]
        val i = modeCodes.indexOf(c)
        if (i >= 0) return modeNames[i]
        legacyModeNames[c]?.let { return it }
        return c.uppercase()
    }

    private fun modeDisplayToCode(text: String): String {
        val t = text.trim()
        if (t.startsWith("ATXT", ignoreCase = true)) return "atxt"
        val i = modeNames.indexOfFirst { it.equals(t, ignoreCase = true) }
        return if (i >= 0) modeCodes[i] else t.lowercase()
    }

    /** ATXT hanya untuk server lama mode tetap ATXT. Terhadap
     *  server auto ia gagal diam-diam, jadi jangan pernah
     *  terpilih tanpa peringatan yang terlihat. */
    private fun warnIfAtxt(code: String) {
        if (!code.equals("atxt", ignoreCase = true)) return
        val msg = "Mode ATXT lama: hanya untuk server ATXT lama, " +
            "tidak jalan di server auto. Pakai Otomatis/AAAA bila ragu."
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
        TunnelLog.add(msg)
    }

    private fun isPskHex(value: String): Boolean =
        value.matches(Regex("[0-9a-fA-F]{64}"))

    private fun setModeField(code: String) {
        val disp = modeCodeToDisplay(code)
        (etMode as? AutoCompleteTextView)?.setText(disp, false) ?: etMode.setText(disp)
    }

    // Pilihan DNS resolver — dropdown HANYA UDP/TCP (keputusan
    // Paulina 2026-12-15): Auto (DNS operator, UDP), 1.1.1.1
    // Cloudflare, 8.8.8.8 + 8.8.4.4 Google (8.8.4.4 memang DNS
    // Google kedua), masing-masing UDP dan TCP, lalu Manual.
    // Transport lain (DoT/DoH/DoQ/DoH3) hanya tampil di Manual:
    // ketik dot://nama, doh://nama/dns-query, doq://nama,
    // doh3://nama/dns-query (port/path boleh lengkap). Yang
    // disimpan tetap string polos ("auto"/"8.8.4.4"/"tcp://8.8.4.4"/
    // teks manual) supaya link akun &resolver= tetap terbaca;
    // kata lama "doq"/"doh3" tampil sebagai Manual apa adanya.
    private val resolverNames = arrayOf(
        "Auto (DNS operator)",
        "1.1.1.1 (UDP)", "8.8.8.8 (UDP)", "8.8.4.4 (UDP)",
        "1.1.1.1 (TCP)", "8.8.8.8 (TCP)", "8.8.4.4 (TCP)",
        "Manual",
    )
    private val resolverValues = arrayOf(
        "auto", "1.1.1.1", "8.8.8.8", "8.8.4.4",
        "tcp://1.1.1.1", "tcp://8.8.8.8", "tcp://8.8.4.4",
    )

    /** Tampilkan pilihan resolver sesuai nilai tersimpan.
     *  Nilai di luar dropdown -> "Manual" + kolom ketik ditampilkan. */
    private fun setResolverField(value: String) {
        val v = value.trim()
        val idx = when {
            v.isEmpty() -> 0
            else -> resolverValues.indexOfFirst { it.equals(v, ignoreCase = true) }
        }
        if (idx >= 0) {
            (etResolver as? AutoCompleteTextView)?.setText(resolverNames[idx], false)
                ?: etResolver.setText(resolverNames[idx])
            layoutResolverManual.visibility = View.GONE
        } else {
            (etResolver as? AutoCompleteTextView)?.setText(resolverNames.last(), false)
                ?: etResolver.setText(resolverNames.last())
            etResolverManual.setText(v)
            layoutResolverManual.visibility = View.VISIBLE
        }
    }

    /** Nilai resolver yang disimpan/dikirim. Manual kosong jatuh ke
     *  "auto" supaya tidak diam-diam jadi server langsung. */
    private fun resolverFieldValue(): String {
        val sel = etResolver.text.toString().trim()
        val idx = resolverNames.indexOf(sel)
        return when {
            idx in resolverValues.indices -> resolverValues[idx]
            sel == resolverNames.last() ->
                etResolverManual.text.toString().trim().ifEmpty { "auto" }
            sel.isEmpty() -> "auto"
            else -> sel
        }
    }

    // Pilihan Socket UDP bersamaan — angka apa adanya (batas mesin
    // -s hanya 1/2/4). Yang disimpan tetap slot nilai akun yang
    // sudah ada: "1" bawaan, "2", "4". Nilai kosong atau tidak
    // dikenal tampil sebagai 1.
    private val jalurNames = arrayOf(
        "1 — paling hemat (bawaan)", "2 — lebih ngebut", "4 — paling ngebut"
    )
    private val jalurValues = arrayOf("1", "2", "4")

    private fun setJalurField(value: String) {
        val idx = jalurValues.indexOf(value.trim())
        val disp = if (idx >= 0) jalurNames[idx] else jalurNames[0]
        (etJalur as? AutoCompleteTextView)?.setText(disp, false) ?: etJalur.setText(disp)
    }

    private fun jalurFieldValue(): String {
        val idx = jalurNames.indexOf(etJalur.text.toString().trim())
        return if (idx >= 0) jalurValues[idx] else "1"
    }

    // Pilihan Jumlah jalur bersamaan — bahasa sederhana, angka
    // jalurnya tampil apa adanya (1 sampai 7, batas mesin -t).
    // Yang disimpan: 2 jalur = "" (bawaan mesin, tanpa flag),
    // pilihan lain angka teksnya ("1", "3".."7"). Nilai lama
    // "sedang"/"agresif" dibaca sebagai 3/4 jalur (lihat
    // normalizeModeJalur); kosong/tidak dikenal tampil 2 jalur.
    private val modeJalurNames = arrayOf(
        "1 tunnel — paling hemat",
        "2 tunnel — bawaan, paling aman",
        "3 tunnel — lebih ngebut",
        "4 tunnel — ngebut",
        "5 tunnel — sangat ngebut",
        "6 tunnel — sangat ngebut",
        "7 tunnel — paling ngebut"
    )
    private val modeJalurValues = arrayOf("1", "", "3", "4", "5", "6", "7")

    private fun setModeJalurField(value: String) {
        val idx = modeJalurValues.indexOf(normalizeModeJalur(value))
        val disp = if (idx >= 0) modeJalurNames[idx] else modeJalurNames[1]
        (etModeJalur as? AutoCompleteTextView)?.setText(disp, false) ?: etModeJalur.setText(disp)
    }

    private fun modeJalurFieldValue(): String {
        val idx = modeJalurNames.indexOf(etModeJalur.text.toString().trim())
        return if (idx >= 0) modeJalurValues[idx] else ""
    }

    // Pilihan Window — label sederhana untuk
    // pemula, angka pengalinya ditampilkan di pilihan (batas
    // mesin -w hanya 1/2/4). Yang disimpan tetap
    // netral: Standar = "" (bawaan), Cepat = "cepat", Ngegas =
    // "ngegas". Nilai kosong atau tidak dikenal tampil sebagai
    // Standar.
    private val jendelaNames = arrayOf(
        "Standar (1x) — bawaan", "Cepat (2x)", "Ngegas (4x)"
    )
    private val jendelaValues = arrayOf("", "cepat", "ngegas")

    private fun setJendelaField(value: String) {
        val idx = jendelaValues.indexOf(normalizeWindow(value))
        val disp = if (idx >= 0) jendelaNames[idx] else jendelaNames[0]
        (etJendela as? AutoCompleteTextView)?.setText(disp, false) ?: etJendela.setText(disp)
    }

    private fun jendelaFieldValue(): String {
        val idx = jendelaNames.indexOf(etJendela.text.toString().trim())
        return if (idx >= 0) jendelaValues[idx] else ""
    }

    // Pilihan ukuran paket DNS (EDNS0) — dropdown bertingkat,
    // bukan isian manual. Yang disimpan tetap slot nilai akun
    // yang sudah ada: bawaan = "" (4096, tanpa flag ke mesin),
    // lalu "3072", "2048", "1400", "1232", "1024", "768", "512"
    // (mesin -e menerima 512-4096).
    // Nilai "4096" dari link lama tampil sebagai Bawaan; nilai lain
    // di luar pilihan (mis. 514) juga tampil Bawaan dan menjadi
    // bawaan pada simpan berikutnya.
    private val ednsNames = arrayOf(
        "Paling besar (4096) — bawaan", "3072", "2048", "1400",
        "1232", "1024", "768", "Paling kecil (512)"
    )
    private val ednsValues = arrayOf(
        "", "3072", "2048", "1400", "1232", "1024", "768", "512"
    )

    private fun setEdnsField(value: String) {
        val v = value.trim()
        val idx = if (v == "4096") 0 else ednsValues.indexOf(v)
        val disp = if (idx >= 0) ednsNames[idx] else ednsNames[0]
        (etEdns as? AutoCompleteTextView)?.setText(disp, false) ?: etEdns.setText(disp)
    }

    private fun ednsFieldValue(): String {
        val idx = ednsNames.indexOf(etEdns.text.toString().trim())
        return if (idx >= 0) ednsValues[idx] else ""
    }

    /** Normalkan nilai EDNS dari link/profil lama ke pilihan yang
     *  ada: hanya "1400"/"1232"/"512" yang dipertahankan; "4096"
     *  dan nilai di luar pilihan (mis. 514) menjadi "" (Bawaan).
     *  Dipakai saat impor, muat profil/pref, dan bagikan link —
     *  nilai mentah di luar pilihan tidak pernah tersimpan ulang
     *  atau ikut link hasil bagikan. */
    private fun normalizeEdns(value: String): String =
        value.trim().takeIf { it in ednsValues && it.isNotEmpty() } ?: ""

    /** Normalkan nilai Socket UDP dari link/profil lama: hanya
     *  "1"/"2"/"4" yang dipertahankan; nilai lain menjadi ""
     *  (1, bawaan). Nilai ini tidak pernah ikut link hasil bagikan. */
    private fun normalizeUsocks(value: String): String =
        value.trim().takeIf { it in jalurValues } ?: ""

    /** Normalkan nilai Jendela kirim dari link/profil lama: hanya
     *  "cepat"/"ngegas" yang dipertahankan; "standar", kosong, dan
     *  nilai lain menjadi "" (Standar). Nilai ini tidak pernah
     *  ikut link hasil bagikan. */
    private fun normalizeWindow(value: String): String =
        value.trim().lowercase().takeIf { it == "cepat" || it == "ngegas" } ?: ""

    /** Normalkan nilai Jumlah jalur dari profil lama/link: nilai
     *  lama "sedang" = 3 jalur, "agresif" = 4 jalur; angka
     *  "1"/"3"/"4"/"5"/"6"/"7" dipertahankan; "2", "standar",
     *  kosong, dan nilai lain menjadi "" (2 jalur, bawaan mesin).
     *  Nilai ini tidak pernah ikut link hasil bagikan. */
    private fun normalizeModeJalur(value: String): String =
        when (value.trim().lowercase()) {
            "sedang" -> "3"
            "agresif" -> "4"
            "1", "3", "4", "5", "6", "7" -> value.trim()
            else -> ""
        }


    // Pilihan mode aplikasi — label sederhana. Yang disimpan:
    // "all" (semua), "selected" (hanya dipilih), "except"
    // (semua kecuali dipilih).
    private val appModeNames = arrayOf(
        "Semua aplikasi", "Hanya aplikasi dipilih",
        "Semua kecuali aplikasi dipilih"
    )
    private val appModeValues = arrayOf("all", "selected", "except")

    private fun setAppModeField(value: String) {
        val idx = appModeValues.indexOf(value.trim())
        val disp = if (idx >= 0) appModeNames[idx] else appModeNames[0]
        (etAppMode as? AutoCompleteTextView)?.setText(disp, false) ?: etAppMode.setText(disp)
        refreshAppSummary()
    }

    private fun appModeFieldValue(): String {
        val idx = appModeNames.indexOf(etAppMode.text.toString().trim())
        return if (idx >= 0) appModeValues[idx] else "all"
    }

    private fun refreshAppSummary() {
        if (!::tvAppSummary.isInitialized) return
        val mode = if (::etAppMode.isInitialized) appModeFieldValue() else appModeValue
        tvAppSummary.text = when {
            mode == "selected" && allowedApps.isEmpty() ->
                "Belum ada aplikasi dipilih."
            mode == "selected" ->
                "${allowedApps.size} aplikasi dipilih memakai VPN."
            mode == "except" && allowedApps.isNotEmpty() ->
                "${allowedApps.size} aplikasi tidak memakai VPN, sisanya memakai."
            else -> "Semua aplikasi memakai VPN."
        }
        if (::btnPickApps.isInitialized) {
            btnPickApps.text = if (allowedApps.isEmpty()) "PILIH APLIKASI"
                else "PILIH APLIKASI (${allowedApps.size})"
        }
    }

    /** Simpan whitelist global; dipanggil saat dialog pilihan
     *  disimpan dan dari saveFields (SIMPAN / SAMBUNGKAN). */
    private fun saveAppWhitelist() {
        val arr = org.json.JSONArray()
        for (pkg in allowedApps.sorted()) arr.put(pkg)
        getSharedPreferences("embengdns", MODE_PRIVATE).edit()
            .putString("app_mode", appModeValue)
            .putString("allowed_apps_json", arr.toString()).apply()
    }

    private fun loadAppWhitelist() {
        val prefs = getSharedPreferences("embengdns", MODE_PRIVATE)
        appModeValue = when (prefs.getString("app_mode", "all")) {
            "selected" -> "selected"
            "except" -> "except"
            else -> "all"
        }
        allowedApps.clear()
        try {
            val arr = org.json.JSONArray(prefs.getString("allowed_apps_json", "[]"))
            for (i in 0 until arr.length()) {
                val pkg = arr.optString(i).trim()
                if (pkg.isNotEmpty() && pkg != packageName) allowedApps.add(pkg)
            }
        } catch (_: Exception) {}
    }

    /**
     * Dialog pilih aplikasi: daftar aplikasi yang bisa dibuka dari
     * launcher (queries MAIN/LAUNCHER di manifest, tanpa izin
     * daftar-semua-aplikasi), aplikasi sendiri dikecualikan karena
     * trafik mesin memang harus di luar TUN. Centang disimpan
     * langsung saat SIMPAN dialog ditekan.
     */
    private fun showPickAppsDialog() {
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val byPackage = linkedMapOf<String, String>()
        try {
            @Suppress("DEPRECATION")
            for (info in packageManager.queryIntentActivities(launcher, 0)) {
                val pkg = info.activityInfo?.packageName ?: continue
                if (pkg == packageName) continue
                if (pkg !in byPackage) {
                    byPackage[pkg] = info.loadLabel(packageManager).toString()
                        .ifEmpty { pkg }
                }
            }
        } catch (_: Exception) {}
        if (byPackage.isEmpty()) {
            Toast.makeText(this, "Daftar aplikasi tidak terbaca", Toast.LENGTH_SHORT).show()
            return
        }
        val pkgs = byPackage.keys.sortedBy { byPackage[it]!!.lowercase() }
        val labels = pkgs.map { byPackage[it]!! }.toTypedArray()
        val checked = BooleanArray(pkgs.size) { pkgs[it] in allowedApps }
        android.app.AlertDialog.Builder(this)
            .setTitle(
                if (appModeValue == "except") "Aplikasi yang tidak memakai VPN"
                else "Aplikasi yang memakai VPN"
            )
            .setMultiChoiceItems(labels, checked) { _, which, isChecked ->
                checked[which] = isChecked
            }
            .setPositiveButton("SIMPAN") { _, _ ->
                allowedApps.clear()
                for (i in pkgs.indices) if (checked[i]) allowedApps.add(pkgs[i])
                // Memilih aplikasi berarti mode-nya memang hanya
                // aplikasi dipilih; kosong dikembalikan ke semua
                // supaya tidak ada keadaan "selected tapi kosong"
                // yang membingungkan saat menyambung. Mode
                // "kecuali" dipertahankan apa adanya, termasuk
                // kosong (semua memakai VPN).
                if (appModeValue != "except") {
                    appModeValue = if (allowedApps.isEmpty()) "all" else "selected"
                }
                setAppModeField(appModeValue)
                saveAppWhitelist()
                refreshAppSummary()
            }
            .setNeutralButton("Kosongkan") { _, _ ->
                allowedApps.clear()
                if (appModeValue != "except") appModeValue = "all"
                setAppModeField(appModeValue)
                saveAppWhitelist()
                refreshAppSummary()
            }
            .setNegativeButton("Batal", null)
            .show()
    }

    // Pilihan Operator — label apa adanya di Profiles. Yang disimpan
    // kode singkatnya; "" (Otomatis) adalah bawaan. Pilihan manual
    // menimpa deteksi otomatis nama operator SIM/jaringan.
    private val operatorNames = arrayOf(
        "Otomatis", "by.U", "Telkomsel", "XL", "AXIS", "Indosat",
        "Tri", "Smartfren", "Lainnya"
    )
    private val operatorValues = arrayOf(
        "", "byu", "tsel", "xl", "axis", "isat", "tri", "sf", "netral"
    )

    private fun setOperatorField(value: String) {
        val idx = operatorValues.indexOf(value.trim())
        val disp = if (idx >= 0) operatorNames[idx] else operatorNames[0]
        (etOperator as? AutoCompleteTextView)?.setText(disp, false) ?: etOperator.setText(disp)
    }

    private fun operatorFieldValue(): String {
        val idx = operatorNames.indexOf(etOperator.text.toString().trim())
        return if (idx >= 0) operatorValues[idx] else ""
    }

    // Susun teks dari char array supaya domain hasil pemetaan tidak
    // tampil sebagai string utuh di DEX.
    private fun cs(vararg c: Char): String = String(c)

    private fun operatorDomainFor(code: String): String = when (code) {
        "byu" -> cs('b', 'y', 'u', '.', 'i', 'd')
        "tsel" -> cs('t', 'e', 'l', 'k', 'o', 'm', 's', 'e', 'l', '.', 'c', 'o', 'm')
        "xl", "axis" -> cs('x', 'l', '.', 'c', 'o', '.', 'i', 'd')
        "isat" -> cs('i', 'n', 'd', 'o', 's', 'a', 't', 'o', 'o', 'r', 'e', 'd', 'o', 'o', '.', 'c', 'o', 'm')
        "tri" -> cs('t', 'r', 'i', '.', 'c', 'o', '.', 'i', 'd')
        "sf" -> cs('s', 'm', 'a', 'r', 't', 'f', 'r', 'e', 'n', '.', 'c', 'o', 'm')
        else -> cs('g', 'o', 'o', 'g', 'l', 'e', '.', 'c', 'o', 'm')
    }

    /**
     * Deteksi operator dari nama jaringan + nama SIM (keduanya bisa
     * dibaca tanpa izin runtime; tidak ada izin baru). by.U dicek
     * paling dulu karena ia sub-merek Telkomsel — nama jaringan bisa
     * berbunyi Telkomsel sementara nama SIM-nya by.U. AXIS adalah
     * sub-merek XL, jadi dipetakan ke domain XL. Tidak dikenal
     * (WiFi/emulator/nama kosong) jatuh ke domain netral populer:
     * tetap dijawab resolver dan tampak seperti penjelajahan biasa,
     * lebih baik daripada mematikan query pendamping sama sekali.
     */
    private fun detectedOperatorDomain(): String {
        val names = try {
            val tm = getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            listOf(tm?.networkOperatorName, tm?.simOperatorName)
                .filterNotNull().joinToString(" ").lowercase()
        } catch (_: Exception) {
            ""
        }
        // Cocokkan KATA UTUH saja: nama dipecah jadi kata-kata,
        // bukan substring longgar — potongan pendek seperti "by",
        // "tri", atau "xl" di dalam kata lain tidak boleh salah
        // memetakan operator. Nama bertitik seperti merek by.U
        // terpecah jadi dua kata, jadi dicek sebagai pasangan.
        val words = names.split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }.toSet()
        val code = when {
            (cs('b', 'y') in words && "u" in words) || cs('b', 'y', 'u') in words -> "byu"
            cs('a', 'x', 'i', 's') in words -> "xl"
            cs('i', 'n', 'd', 'o', 's', 'a', 't') in words ||
                cs('i', 'm', '3') in words ||
                cs('o', 'o', 'r', 'e', 'd', 'o', 'o') in words -> "isat"
            cs('s', 'm', 'a', 'r', 't', 'f', 'r', 'e', 'n') in words -> "sf"
            cs('t', 'r', 'i') in words ||
                cs('h', 'u', 't', 'c', 'h', 'i', 's', 'o', 'n') in words ||
                "3" in words -> "tri"
            cs('t', 'e', 'l', 'k', 'o', 'm', 's', 'e', 'l') in words ||
                cs('t', 's', 'e', 'l') in words -> "tsel"
            cs('x', 'l') in words -> "xl"
            else -> ""
        }
        return operatorDomainFor(code)
    }

    /**
     * Domain query pendamping: manual menimpa deteksi otomatis.
     * Saklar mati mengembalikan "" — service meneruskannya ke mesin
     * sebagai flag -x (query pendamping mati, seperti v1), apa pun
     * pilihan operatornya.
     */
    private fun operatorDomain(): String = when {
        !pendampingValue -> ""
        operatorValue.isEmpty() -> detectedOperatorDomain()
        else -> operatorDomainFor(operatorValue)
    }

    // Pilihan DNS untuk aplikasi (Fake DNS) — siap pakai + Manual.
    // Yang disimpan tetap alamat IP teksnya di slot dnsInternet
    // akun yang sudah ada; kosong dibaca sebagai 1.1.1.1 (bawaan
    // service). Manual = isi IP sendiri di kolom bawahnya.
    private val dnsInternetNames = arrayOf(
        "1.1.1.1 — bawaan", "8.8.8.8", "9.9.9.9", "94.140.14.14",
        "Manual (isi sendiri)"
    )
    private val dnsInternetValues = arrayOf(
        "1.1.1.1", "8.8.8.8", "9.9.9.9", "94.140.14.14", ""
    )

    private fun setDnsInternetField(value: String) {
        val v = value.trim()
        val idx = dnsInternetValues.indexOf(v)
        if (v.isEmpty() || idx == 0) {
            (etDnsInternetMode as? AutoCompleteTextView)
                ?.setText(dnsInternetNames[0], false)
                ?: etDnsInternetMode.setText(dnsInternetNames[0])
            etDnsInternet.setText("")
            layoutDnsInternetManual.visibility = View.GONE
        } else if (idx > 0) {
            (etDnsInternetMode as? AutoCompleteTextView)
                ?.setText(dnsInternetNames[idx], false)
                ?: etDnsInternetMode.setText(dnsInternetNames[idx])
            etDnsInternet.setText("")
            layoutDnsInternetManual.visibility = View.GONE
        } else {
            (etDnsInternetMode as? AutoCompleteTextView)
                ?.setText(dnsInternetNames[4], false)
                ?: etDnsInternetMode.setText(dnsInternetNames[4])
            etDnsInternet.setText(v)
            layoutDnsInternetManual.visibility = View.VISIBLE
        }
    }

    private fun dnsInternetFieldValue(): String {
        val idx = dnsInternetNames.indexOf(etDnsInternetMode.text.toString().trim())
        return if (idx == 4) etDnsInternet.text.toString().trim()
            else if (idx >= 0) dnsInternetValues[idx]
            else "1.1.1.1"
    }

    /** True bila Manual dipilih tapi isinya bukan alamat IPv4. */
    private fun dnsInternetManualInvalid(): Boolean {
        val idx = dnsInternetNames.indexOf(etDnsInternetMode.text.toString().trim())
        if (idx != 4) return false
        val v = etDnsInternet.text.toString().trim()
        if (v.isEmpty()) return false
        val parts = v.split(".")
        return parts.size != 4 || parts.any {
            it.isEmpty() || it.any { c -> !c.isDigit() } ||
                (it.toIntOrNull() ?: 256) > 255
        }
    }

    // Pilihan jeda sambung ulang — diteruskan ke service sebagai
    // batas jeda percobaan ulang. Yang disimpan: "" = Standar
    // (2-30 detik, bawaan lama), "cepat" (1-10 detik),
    // "santai" (5-60 detik).
    private val reconnectSpeedNames = arrayOf(
        "Standar (2–30 detik) — bawaan", "Cepat (1–10 detik)",
        "Santai (5–60 detik)"
    )
    private val reconnectSpeedValues = arrayOf("", "cepat", "santai")

    private fun setReconnectSpeedField(value: String) {
        val idx = reconnectSpeedValues.indexOf(value.trim().lowercase())
        val disp = if (idx >= 0) reconnectSpeedNames[idx] else reconnectSpeedNames[0]
        (etReconnectSpeed as? AutoCompleteTextView)?.setText(disp, false)
            ?: etReconnectSpeed.setText(disp)
    }

    private fun reconnectSpeedFieldValue(): String {
        val idx = reconnectSpeedNames.indexOf(etReconnectSpeed.text.toString().trim())
        return if (idx >= 0) reconnectSpeedValues[idx] else ""
    }

    // Pilihan cek ping tiap berapa detik (loop ping layar utama).
    private val pingIntervalNames = arrayOf(
        "5 detik", "10 detik — bawaan", "20 detik", "30 detik"
    )
    private val pingIntervalValues = arrayOf(5, 10, 20, 30)

    private fun setPingIntervalField(sec: Int) {
        val idx = pingIntervalValues.indexOf(sec)
        val disp = if (idx >= 0) pingIntervalNames[idx] else pingIntervalNames[1]
        (etPingInterval as? AutoCompleteTextView)?.setText(disp, false)
            ?: etPingInterval.setText(disp)
    }

    private fun pingIntervalFieldValue(): Int {
        val idx = pingIntervalNames.indexOf(etPingInterval.text.toString().trim())
        return if (idx >= 0) pingIntervalValues[idx] else 10
    }

    // Pilihan batas cek ping gagal berturut-turut sebelum
    // sambung ulang otomatis / status "Tidak ada internet".
    private val pingFailLimitNames = arrayOf(
        "3 kali — cepat tanggap", "6 kali", "9 kali — bawaan",
        "15 kali — sabar"
    )
    private val pingFailLimitValues = arrayOf(3, 6, 9, 15)

    private fun setPingFailLimitField(limit: Int) {
        val idx = pingFailLimitValues.indexOf(limit)
        val disp = if (idx >= 0) pingFailLimitNames[idx] else pingFailLimitNames[2]
        (etPingFailLimit as? AutoCompleteTextView)?.setText(disp, false)
            ?: etPingFailLimit.setText(disp)
    }

    private fun pingFailLimitFieldValue(): Int {
        val idx = pingFailLimitNames.indexOf(etPingFailLimit.text.toString().trim())
        return if (idx >= 0) pingFailLimitValues[idx] else 9
    }

    /** Baca pilihan umum HP dari kolom Pengaturan ke variabel. */
    private fun readGeneralSettingsFromFields() {
        autoReconnectValue = swAutoReconnect.isChecked
        reconnectSpeedValue = reconnectSpeedFieldValue()
        pingIntervalSec = pingIntervalFieldValue()
        pingFailLimit = pingFailLimitFieldValue()
    }

    /**
     * Pilih cepat: isi empat pilihan kecepatan sekaligus.
     * Hanya mengisi kolom — pengguna tetap menekan SIMPAN
     * (atau langsung SAMBUNGKAN, yang membaca kolom yang sama).
     */
    private fun applyPreset(name: String) {
        when (name) {
            "hemat" -> {
                usocksValue = "1"; modeJalurValue = "1"
                ednsValue = "1400"; windowValue = ""
            }
            "ngebut" -> {
                usocksValue = "4"; modeJalurValue = "4"
                ednsValue = ""; windowValue = "cepat"
            }
            "maksimal" -> {
                usocksValue = "4"; modeJalurValue = "7"
                ednsValue = ""; windowValue = "ngegas"
            }
            else -> {
                usocksValue = "2"; modeJalurValue = ""
                ednsValue = ""; windowValue = ""
            }
        }
        setJalurField(usocksValue)
        setModeJalurField(modeJalurValue)
        setEdnsField(ednsValue)
        setJendelaField(windowValue)
        Toast.makeText(
            this, "Pilihan terisi — tekan SIMPAN di bawah",
            Toast.LENGTH_SHORT
        ).show()
    }

    /**
     * Kembalikan semua pilihan panel Pengaturan ke bawaan.
     * Akun (nama/DNS/domain/kunci/mode) dan daftar aplikasi
     * pilihan TIDAK dihapus. Hanya mengisi kolom; SIMPAN yang
     * menyimpannya.
     */
    private fun resetSettingsToDefault() {
        usocksValue = "2"; setJalurField(usocksValue)
        modeJalurValue = ""; setModeJalurField(modeJalurValue)
        ednsValue = ""; setEdnsField(ednsValue)
        windowValue = ""; setJendelaField(windowValue)
        operatorValue = ""; setOperatorField(operatorValue)
        pendampingValue = false; swPendamping.isChecked = false
        setDnsInternetField("1.1.1.1")
        appModeValue = "all"; setAppModeField(appModeValue)
        autoReconnectValue = true; swAutoReconnect.isChecked = true
        reconnectSpeedValue = ""; setReconnectSpeedField(reconnectSpeedValue)
        pingIntervalSec = 10; setPingIntervalField(pingIntervalSec)
        pingFailLimit = 9; setPingFailLimitField(pingFailLimit)
        TunnelLog.enabled = true; swLog.isChecked = true
        refreshAppSummary()
        Toast.makeText(
            this, "Kembali ke bawaan — tekan SIMPAN di bawah",
            Toast.LENGTH_SHORT
        ).show()
    }

    /** Warna dari resource aktif (values terang / values-night gelap). */
    private fun themeColor(colorRes: Int): Int = resources.getColor(colorRes, theme)

    /**
     * Adapter dropdown TANPA penyaringan. ArrayAdapter bawaan menyaring
     * daftar memakai teks yang sedang tampil, jadi pilihan yang sudah
     * terpilih (mis. "Auto (DNS operator)" / "AAAA") hanya cocok dengan
     * dirinya sendiri dan dropdown cuma menampilkan 1 item. Di sini
     * filter selalu mengembalikan seluruh item, dan getCount/getItem
     * selalu membaca daftar penuh — semua pilihan tampil setiap kali
     * dropdown dibuka, urutan dan indeks klik tidak berubah.
     * Warna teks item diambil dari resource tema aktif supaya terbaca
     * di mode terang maupun gelap.
     */
    private inner class NoFilterAdapter(items: Array<String>) :
        ArrayAdapter<String>(
            this@MainActivity,
            android.R.layout.simple_dropdown_item_1line,
            items
        ) {
        private val allItems = items.toList()

        private val noFilter = object : Filter() {
            override fun performFiltering(constraint: CharSequence?): FilterResults =
                FilterResults().apply {
                    values = allItems
                    count = allItems.size
                }

            override fun publishResults(constraint: CharSequence?, results: FilterResults?) {
                this@NoFilterAdapter.notifyDataSetChanged()
            }
        }

        override fun getCount(): Int = allItems.size

        override fun getItem(position: Int): String = allItems[position]

        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View =
            (super.getView(position, convertView, parent) as TextView).apply {
                setTextColor(themeColor(R.color.embeng_text_primary))
            }

        override fun getDropDownView(position: Int, convertView: View?, parent: ViewGroup): View =
            (super.getDropDownView(position, convertView, parent) as TextView).apply {
                setTextColor(themeColor(R.color.embeng_text_primary))
            }

        override fun getFilter(): Filter = noFilter
    }

    /** Satu akun tersimpan (maks 5). Disimpan sebagai JSON di SharedPreferences.
     *  v2: akun TIDAK pakai user/pass — proxy tanpa login (lihat hapus-auth
     *  2026-12-09). Profil lama yang masih menyimpan "user"/"pass" tetap
     *  terbaca (kunci itu diabaikan, tidak dibaca lagi). */
    private data class Acct(
        val name: String, val dns: String, val domain: String, val psk: String,
        val mode: String, val dnsInternet: String,
        val resolver: String = "",
        val edns: String = "",
        val usocks: String = "",
        val operator: String = "",
        val pendamping: Boolean = false,
        val window: String = "",
        val modejalur: String = ""
    )

    private fun loadAccounts(): MutableList<Acct> {
        val out = mutableListOf<Acct>()
        try {
            val arr = org.json.JSONArray(
                getSharedPreferences("embengdns", MODE_PRIVATE).getString("accounts_json", "[]")
            )
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                val operatorRaw = o.optString("operator")
                // Migrasi nilai lama: "off" dulu berarti query
                // pendamping mati di dropdown Operator. Sekarang itu
                // saklar terpisah, jadi operator kembali Otomatis dan
                // saklar tampil mati. Akun lama tanpa kunci saklar
                // memakai bawaan mati; kunci yang sudah tersimpan
                // dihormati apa adanya.
                val pendamping = when {
                    operatorRaw == "off" -> false
                    o.has("pendamping") -> o.optBoolean("pendamping", false)
                    else -> false
                }
                out.add(Acct(
                    o.optString("name"), o.optString("dns"), o.optString("domain"),
                    o.optString("psk").ifEmpty { o.optString("pubkey") }, o.optString("mode"), o.optString("dns_internet"),
                    o.optString("resolver"), normalizeEdns(o.optString("edns")),
                    normalizeUsocks(o.optString("usocks")),
                    if (operatorRaw == "off") "" else operatorRaw,
                    pendamping,
                    normalizeWindow(o.optString("window")),
                    normalizeModeJalur(o.optString("modejalur"))
                ))
            }
        } catch (_: Exception) {}
        return out
    }

    private fun saveAccounts() {
        val arr = org.json.JSONArray()
        for (a in accounts) {
            arr.put(org.json.JSONObject().apply {
                put("name", a.name); put("dns", a.dns); put("domain", a.domain)
                put("psk", a.psk); put("mode", a.mode)
                put("dns_internet", a.dnsInternet)
                put("resolver", a.resolver)
                put("edns", normalizeEdns(a.edns))
                put("usocks", normalizeUsocks(a.usocks))
                put("operator", a.operator)
                put("pendamping", a.pendamping)
                put("window", normalizeWindow(a.window))
                put("modejalur", normalizeModeJalur(a.modejalur))
            })
        }
        getSharedPreferences("embengdns", MODE_PRIVATE).edit()
            .putString("accounts_json", arr.toString()).apply()
    }

    /** Isi semua isian dari akun yang dipilih; simpan sebagai akun aktif. */
    private fun fillFromAccount(a: Acct) {
        etAccountName.setText(a.name)
        etDns.setText(a.dns)
        setResolverField(a.resolver)
        etDomain.setText(a.domain)
        etPsk.setText(a.psk)
        setModeField(a.mode)
        ednsValue = normalizeEdns(a.edns)
        setEdnsField(ednsValue)
        usocksValue = normalizeUsocks(a.usocks)
        setJalurField(usocksValue)
        windowValue = normalizeWindow(a.window)
        setJendelaField(windowValue)
        modeJalurValue = normalizeModeJalur(a.modejalur)
        setModeJalurField(modeJalurValue)
        operatorValue = if (a.operator == "off") "" else a.operator
        setOperatorField(operatorValue)
        pendampingValue = a.pendamping && a.operator != "off"
        swPendamping.isChecked = pendampingValue
        setDnsInternetField(a.dnsInternet)
        accountName = a.name
        getSharedPreferences("embengdns", MODE_PRIVATE).edit()
            .putString("active_account", a.name).apply()
    }

    /** Gambar ulang daftar profil ala v2rayNG: ketuk baris = pilih & pakai,
     *  logo bagikan di ujung = salin link, logo sampah = hapus.
     *  Yang aktif ditandai ✓ dan kartu cokelat-oranye (mengikuti tema HP).
     *  Perubahan di sini visual saja; listener dan urutan aksi sama. */
    private fun refreshProfiles() {
        layoutProfiles.removeAllViews()
        val active = getSharedPreferences("embengdns", MODE_PRIVATE)
            .getString("active_account", "") ?: ""
        fun dp(value: Int): Int =
            (value * resources.displayMetrics.density).toInt()
        for (a in accounts) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(12) }
                setPadding(dp(18), dp(16), dp(12), dp(16))
                isClickable = true
                isFocusable = true
                setBackgroundResource(
                    if (a.name == active) R.drawable.bg_profile_row_active
                    else R.drawable.bg_profile_row
                )
            }
            val texts = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f
                )
            }
            val nameView = TextView(this).apply {
                text = if (a.name == active) "${a.name} ✓" else a.name
                textSize = 17f
                setTextColor(themeColor(R.color.embeng_text_primary))
                setTypeface(null, android.graphics.Typeface.BOLD)
            }
            val sumView = TextView(this).apply {
                text = "${a.dns} • ${modeCodeToDisplay(a.mode)}"
                textSize = 13f
                setPadding(0, dp(3), 0, 0)
                setTextColor(themeColor(R.color.embeng_text_secondary))
            }
            texts.addView(nameView)
            texts.addView(sumView)
            val share = ImageButton(this).apply {
                setImageResource(android.R.drawable.ic_menu_share)
                setBackgroundResource(R.drawable.bg_icon_button)
                setColorFilter(themeColor(R.color.embeng_accent))
                setPadding(dp(11), dp(11), dp(11), dp(11))
                layoutParams = LinearLayout.LayoutParams(dp(48), dp(48)).apply {
                    leftMargin = dp(8)
                }
                contentDescription = "Bagikan akun ${a.name}"
            }
            val trash = ImageButton(this).apply {
                setImageResource(android.R.drawable.ic_menu_delete)
                setBackgroundResource(R.drawable.bg_icon_button)
                setColorFilter(themeColor(R.color.embeng_icon_muted))
                setPadding(dp(11), dp(11), dp(11), dp(11))
                layoutParams = LinearLayout.LayoutParams(dp(48), dp(48)).apply {
                    leftMargin = dp(8)
                }
                contentDescription = "Hapus akun ${a.name}"
            }
            row.addView(texts)
            row.addView(share)
            row.addView(trash)
            row.setOnClickListener { fillFromAccount(a); refreshProfiles() }
            share.setOnClickListener { shareAccount(a) }
            trash.setOnClickListener {
                android.app.AlertDialog.Builder(this)
                    .setTitle("Hapus akun ${a.name}?")
                    .setPositiveButton("Ya") { _, _ ->
                        accounts.remove(a)
                        saveAccounts()
                        refreshProfiles()
                        accounts.firstOrNull()?.let { fillFromAccount(it) }
                    }
                    .setNegativeButton("Batal", null)
                    .show()
            }
            layoutProfiles.addView(row)
        }
    }

    /**
     * Perbarui log dan ikuti baris terbaru hanya bila pengguna sedang
     * berada di dekat bagian bawah area gulir. Dengan begitu log tetap
     * mengikuti saat ditonton, tetapi halaman tidak melompat ketika
     * pengguna sedang membaca log lama di bagian atas area.
     */
    private fun setLogText(full: String) {
        // Struktur terbukti 7dc3432: tvLog di dalam ScrollView
        // scrollContent. Ikuti baris terbaru hanya bila sedang
        // di dekat bawah, supaya membaca log lama tidak melompat.
        val threshold = (48 * resources.displayMetrics.density).toInt()
        val child = if (scrollContent.childCount > 0) scrollContent.getChildAt(0) else null
        val nearBottom = child == null ||
            scrollContent.scrollY + scrollContent.height >= child.height - threshold
        // Tampilkan ekornya saja: layout teks 100 rb char tiap
        // flush tetap berat di HP kelas A51 walau sudah digabung.
        tvLog.visibility = View.VISIBLE; scrollContent.visibility = View.VISIBLE; tvLog.alpha = 1f; tvLog.text = when { full.isBlank() -> "EmbengDNS — log siap. Ketuk SAMBUNGKAN."; full.length > 20000 -> full.substring(full.length - 20000); else -> full }; tvLog.requestLayout(); scrollContent.requestLayout()
        if (nearBottom) {
            scrollContent.post {
                scrollContent.fullScroll(View.FOCUS_DOWN)
            }
        }
    }

    /** Pasang listener log versi gabungan + baris bukti hidup.
     *  Dipakai onCreate DAN onResume — dulu onResume memasang
     *  listener mentah tanpa penggabungan, membatalkan perbaikan
     *  tiap layar kembali terlihat. */
    private fun installLogListener() {
        if (TunnelLog.text().isEmpty()) {
            TunnelLog.add("EmbengDNS siap. Ketuk SAMBUNGKAN.")
        }
        val stored = TunnelLog.text()
        tvLog.text = if (stored.isNotEmpty()) {
            if (stored.length > 20000) stored.substring(stored.length - 20000) else stored
        } else {
            // Diagnostik render: ditulis LANGSUNG ke tvLog, tidak lewat
            // TunnelLog (yang bisa membuang baris bila enabled=false).
            // Bila baris ini terlihat di screenshot, kartu+tvLog
            // me-render dan masalahnya di jalur data; bila tidak,
            // masalahnya layout. Versi membuktikan APK yang terpasang.
            val ver = try {
                packageManager.getPackageInfo(packageName, 0).versionName ?: "?"
            } catch (e: Exception) { "?" }
            "EmbengDNS v$ver — log siap. Ketuk SAMBUNGKAN."
        }
        tvLog.visibility = View.VISIBLE; scrollContent.visibility = View.VISIBLE; tvLog.alpha = 1f; scrollContent.post { scrollContent.fullScroll(View.FOCUS_DOWN) }; TunnelLog.listener = { full ->
            pendingLogText = full
            if (!logFlushScheduled) {
                logFlushScheduled = true
                logFlushHandler.postDelayed({
                    logFlushScheduled = false
                    if (!isFinishing) setLogText(pendingLogText)
                }, 250)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Pulihkan state sambung bila activity dibuat ulang (mis. rotasi /
        // dimatikan Android) saat dialog izin VPN tampil — tanpa ini
        // pendingStart hilang dan onActivityResult tidak pernah memanggil
        // startTunnel (service tidak pernah start).
        savedInstanceState?.let {
            pendingStart = it.getBoolean("pendingStart", false)
            running = it.getBoolean("running", false)
            lastStartTunnelMs = it.getLong("lastStartTunnelMs", 0L)
        }
        setContentView(R.layout.activity_main)
        tvStatus = findViewById(R.id.tvStatus)
        tvStatusDot = findViewById(R.id.tvStatusDot)
        btnConnect = findViewById(R.id.btnConnect)
        ringConnect = findViewById(R.id.ringConnect)
        btnAddAccount = findViewById(R.id.btnAddAccount)
        btnSaveProfile = findViewById(R.id.btnSaveProfile)
        etAccountName = findViewById(R.id.etAccountName)
        etDns = findViewById(R.id.etDns)
        etResolver = findViewById(R.id.etResolver)
        etResolverManual = findViewById(R.id.etResolverManual)
        layoutResolverManual = findViewById(R.id.layoutResolverManual)
        etDomain = findViewById(R.id.etDomain)
        etPsk = findViewById(R.id.etPsk)
        etMode = findViewById(R.id.etMode)
        etEdns = findViewById(R.id.etEdns)
        etJalur = findViewById(R.id.etJalur)
        etModeJalur = findViewById(R.id.etModeJalur)
        etJendela = findViewById(R.id.etJendela)
        etOperator = findViewById(R.id.etOperator)
        swPendamping = findViewById(R.id.swPendamping)
        etDnsInternet = findViewById(R.id.etDnsInternet)
        etDnsInternetMode = findViewById(R.id.etDnsInternetMode)
        layoutDnsInternetManual = findViewById(R.id.layoutDnsInternetManual)
        etAppMode = findViewById(R.id.etAppMode)
        btnPickApps = findViewById(R.id.btnPickApps)
        tvAppSummary = findViewById(R.id.tvAppSummary)
        swAutoReconnect = findViewById(R.id.swAutoReconnect)
        etReconnectSpeed = findViewById(R.id.etReconnectSpeed)
        etPingInterval = findViewById(R.id.etPingInterval)
        etPingFailLimit = findViewById(R.id.etPingFailLimit)
        swLog = findViewById(R.id.swLog)
        (etMode as? AutoCompleteTextView)?.setAdapter(NoFilterAdapter(modeNames))
        (etResolver as? AutoCompleteTextView)?.setAdapter(NoFilterAdapter(resolverNames))
        (etJalur as? AutoCompleteTextView)?.setAdapter(NoFilterAdapter(jalurNames))
        (etModeJalur as? AutoCompleteTextView)?.setAdapter(NoFilterAdapter(modeJalurNames))
        (etJendela as? AutoCompleteTextView)?.setAdapter(NoFilterAdapter(jendelaNames))
        (etEdns as? AutoCompleteTextView)?.setAdapter(NoFilterAdapter(ednsNames))
        (etOperator as? AutoCompleteTextView)?.setAdapter(NoFilterAdapter(operatorNames))
        (etAppMode as? AutoCompleteTextView)?.setAdapter(NoFilterAdapter(appModeNames))
        (etDnsInternetMode as? AutoCompleteTextView)
            ?.setAdapter(NoFilterAdapter(dnsInternetNames))
        (etReconnectSpeed as? AutoCompleteTextView)
            ?.setAdapter(NoFilterAdapter(reconnectSpeedNames))
        (etPingInterval as? AutoCompleteTextView)
            ?.setAdapter(NoFilterAdapter(pingIntervalNames))
        (etPingFailLimit as? AutoCompleteTextView)
            ?.setAdapter(NoFilterAdapter(pingFailLimitNames))
        (etAppMode as? AutoCompleteTextView)?.setOnItemClickListener { _, _, pos, _ ->
            appModeValue = appModeValues.getOrElse(pos) { "all" }
            refreshAppSummary()
            if (appModeValue != "all" && allowedApps.isEmpty()) showPickAppsDialog()
        }
        // Kolom isi IP DNS sendiri hanya muncul kalau Manual dipilih.
        (etDnsInternetMode as? AutoCompleteTextView)?.setOnItemClickListener { _, _, pos, _ ->
            layoutDnsInternetManual.visibility =
                if (pos == dnsInternetNames.lastIndex) View.VISIBLE else View.GONE
        }
        btnPickApps.setOnClickListener { showPickAppsDialog() }
        findViewById<Button>(R.id.btnPresetHemat)
            .setOnClickListener { applyPreset("hemat") }
        findViewById<Button>(R.id.btnPresetStandar)
            .setOnClickListener { applyPreset("standar") }
        findViewById<Button>(R.id.btnPresetNgebut)
            .setOnClickListener { applyPreset("ngebut") }
        findViewById<Button>(R.id.btnPresetMaksimal)
            .setOnClickListener { applyPreset("maksimal") }
        findViewById<Button>(R.id.btnResetSettings)
            .setOnClickListener { resetSettingsToDefault() }
        // Saklar log di UI utama (kartu log): mati = log berhenti
        // ditulis; pilihan disimpan supaya tidak reset tiap buka.
        swLog.setOnCheckedChangeListener { _, isChecked ->
            TunnelLog.enabled = isChecked
            getSharedPreferences("embengdns", MODE_PRIVATE).edit()
                .putBoolean("log_enabled", isChecked).apply()
        }
        // Kolom ketik manual hanya muncul kalau "Manual" dipilih (terakhir).
        (etResolver as? AutoCompleteTextView)?.setOnItemClickListener { _, _, pos, _ ->
            layoutResolverManual.visibility = if (pos == resolverNames.lastIndex) View.VISIBLE else View.GONE
        }
        tvPing = findViewById(R.id.tvPing)
        // Samakan warna lingkaran + cincin dengan keadaan awal.
        setStatus("Belum terhubung", COLOR_OFF)
        tvLog = findViewById(R.id.tvLog)
        tvLogVersion = findViewById(R.id.tvLogVersion)
        scrollContent = findViewById(R.id.scrollContent)
        // Bukti di header: versi APK + tinggi terukur kartu/teks,
        // ditulis sekali sesudah layout final (bukan post yang bisa
        // terukur sebelum relayout).
        val layoutLog = findViewById<View>(R.id.layoutLog)
        val layoutLogHeader = findViewById<View>(R.id.layoutLogHeader)
        layoutLog.addOnLayoutChangeListener(object : View.OnLayoutChangeListener {
            override fun onLayoutChange(
                v: View, left: Int, top: Int, right: Int, bottom: Int,
                oldLeft: Int, oldTop: Int, oldRight: Int, oldBottom: Int
            ) {
                if (layoutLog.height <= 0 || tvLog.height <= 0) return
                layoutLog.removeOnLayoutChangeListener(this)
                val density = resources.displayMetrics.density
                val ver = try {
                    packageManager.getPackageInfo(packageName, 0).versionName ?: "?"
                } catch (e: Exception) { "?" }
                // Diagnostik posisi: header@ = jarak header dari atas
                // kartu (harus ~12dp), scroll@ = jarak ScrollView,
                // teks = panjang teks tvLog saat layout final.
                tvLogVersion.text =
                    "v$ver · kartu ${(layoutLog.height / density).toInt()}dp" +
                    " · header@${(layoutLogHeader.top / density).toInt()}dp" +
                    " · scroll@${(scrollContent.top / density).toInt()}" +
                    "/${(scrollContent.height / density).toInt()}dp" +
                    " · log ${(tvLog.height / density).toInt()}dp" +
                    " · teks ${tvLog.text.length}"
            }
        })
        btnClearLog = findViewById(R.id.btnClearLog)
        btnMenu = findViewById(R.id.btnMenu)
        btnCloseProfiles = findViewById(R.id.btnCloseProfiles)
        panelProfiles = findViewById(R.id.panelProfiles)
        scrimProfiles = findViewById(R.id.scrimProfiles)
        btnMenu.setOnClickListener { openProfiles() }
        btnCloseProfiles.setOnClickListener { closeProfiles() }
        scrimProfiles.setOnClickListener { closeProfiles() }
        btnSettings = findViewById(R.id.btnSettings)
        btnCloseSettings = findViewById(R.id.btnCloseSettings)
        panelSettings = findViewById(R.id.panelSettings)
        scrimSettings = findViewById(R.id.scrimSettings)
        btnSettings.setOnClickListener { openSettings() }
        btnCloseSettings.setOnClickListener { closeSettings() }
        scrimSettings.setOnClickListener { closeSettings() }
        findViewById<Button>(R.id.btnSaveSettings).setOnClickListener { saveProfileFromFields() }
        // Teks copyright di bawah: ketuk untuk membuka Telegram.
        // Bila tidak ada aplikasi/browser yang bisa membuka, diam saja.
        findViewById<TextView>(R.id.tvCopyright).setOnClickListener {
            try {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://t.me/embengx")))
            } catch (e: Exception) {
                // Tidak ada penangan link; abaikan tanpa crash.
            }
        }
        // Kartu log struktur terbukti 7dc3432: header anak pertama,
        // ScrollView bobot 1 berisi tvLog.

        val prefs = getSharedPreferences("embengdns", MODE_PRIVATE)
        TunnelLog.enabled = prefs.getBoolean("log_enabled", true)
        etDns.setText(prefs.getString("dns", ""))
        setResolverField(prefs.getString("resolver", "") ?: "")
        etDomain.setText(prefs.getString("domain", ""))
        etPsk.setText(prefs.getString("psk", "")?.ifEmpty { prefs.getString("pubkey", "") })
        setModeField(prefs.getString("mode", "") ?: "")
        setDnsInternetField(prefs.getString("dns_internet", "1.1.1.1") ?: "1.1.1.1")
        accountName = prefs.getString("account_name", "") ?: ""
        etAccountName.setText(accountName)
        ednsValue = normalizeEdns(prefs.getString("edns", "") ?: "")
        setEdnsField(ednsValue)
        usocksValue = normalizeUsocks(prefs.getString("usocks", "") ?: "")
        setJalurField(usocksValue)
        windowValue = normalizeWindow(prefs.getString("window", "") ?: "")
        setJendelaField(windowValue)
        modeJalurValue = normalizeModeJalur(prefs.getString("modejalur", "") ?: "")
        setModeJalurField(modeJalurValue)
        val operatorRaw = prefs.getString("operator", "") ?: ""
        operatorValue = if (operatorRaw == "off") "" else operatorRaw
        setOperatorField(operatorValue)
        pendampingValue = when {
            operatorRaw == "off" -> false
            prefs.contains("pendamping") -> prefs.getBoolean("pendamping", false)
            else -> false
        }
        swPendamping.isChecked = pendampingValue
        loadAppWhitelist()
        setAppModeField(appModeValue)
        autoReconnectValue = prefs.getBoolean("auto_reconnect", true)
        swAutoReconnect.isChecked = autoReconnectValue
        reconnectSpeedValue =
            (prefs.getString("reconnect_speed", "") ?: "").trim().lowercase()
                .takeIf { it == "cepat" || it == "santai" } ?: ""
        setReconnectSpeedField(reconnectSpeedValue)
        pingIntervalSec = prefs.getInt("ping_interval_sec", 10)
            .takeIf { it in pingIntervalValues } ?: 10
        setPingIntervalField(pingIntervalSec)
        pingFailLimit = prefs.getInt("ping_fail_limit", 9)
            .takeIf { it in pingFailLimitValues } ?: 9
        setPingFailLimitField(pingFailLimit)
        swLog.isChecked = TunnelLog.enabled

        installLogListener()
        swLog.isChecked = TunnelLog.enabled
        // Salin log = tekan lama teks lognya (tombol SALIN
        // dihapus atas permintaan Daniel). Seluruh isi log
        // disalin, bukan seleksi sebagian; teks log sengaja
        // tidak selectable supaya tekan lama tidak membuka
        // mode seleksi.
        tvLog.setOnLongClickListener {
            val text = TunnelLog.text()
            if (text.isBlank()) {
                Toast.makeText(this, "Log kosong.", Toast.LENGTH_SHORT).show()
            } else {
                val cm = getSystemService(ClipboardManager::class.java)
                cm?.setPrimaryClip(ClipData.newPlainText("log EmbengDNS", text))
                Toast.makeText(this, "Log disalin.", Toast.LENGTH_SHORT).show()
            }
            true
        }
        btnClearLog.setOnClickListener {
            TunnelLog.clear()
            tvLog.text = "EmbengDNS — log siap. Ketuk SAMBUNGKAN."
        }

        layoutProfiles = findViewById(R.id.layoutProfiles)
        // Migrasi sekali: akun lama yang tersimpan di isian pindah jadi akun #1.
        accounts = loadAccounts()
        if (accounts.isEmpty() && etDns.text.toString().isNotEmpty()) {
            accounts.add(Acct(
                accountName.ifEmpty { "Akun 1" },
                etDns.text.toString().trim(), etDomain.text.toString().trim(),
                etPsk.text.toString().trim().lowercase(),
                modeDisplayToCode(etMode.text.toString()),
                dnsInternetFieldValue(),
                resolverFieldValue(), ednsValue, usocksValue, operatorValue, pendampingValue,
                windowValue, modeJalurValue
            ))
            saveAccounts()
        }
        refreshProfiles()
        val active0 = accounts.firstOrNull {
            it.name == (getSharedPreferences("embengdns", MODE_PRIVATE).getString("active_account", "") ?: "")
        } ?: accounts.firstOrNull()
        if (active0 != null) fillFromAccount(active0)

        btnAddAccount.setOnClickListener { showAddAccountDialog() }
        btnSaveProfile.setOnClickListener { saveProfileFromFields() }

        btnConnect.setOnClickListener {
            if (running) {
                // PUTUSKAN selalu berarti berhenti — terhubung maupun
                // masih menyambung/sambung ulang. Dulu ketukan saat
                // menyambung diabaikan selama mesin menunjukkan
                // kemajuan <30 dtk (cek77 #3c): di jalur berat yang
                // baris mesinnya terus mengalir, tombol tidak pernah
                // bisa mematikan VPN, hanya force close yang bisa
                // (laporan XL CAA 2026-12-12). Menyambung lagi cukup
                // ketuk SAMBUNGKAN sesudah berhenti.
                lastStopRequestMs = System.currentTimeMillis()
                startService(Intent(this, EmbengVpnService::class.java).setAction(EmbengVpnService.ACTION_STOP))
                running = false
                stopPingLoop()
                btnConnect.text = "SAMBUNGKAN"
                setStatus("Belum terhubung", COLOR_OFF)
                return@setOnClickListener
            }
            val dns = etDns.text.toString().trim()
            val resolver = resolverFieldValue()
            val domain = cleanDomainInput(etDomain.text.toString())
            val psk = etPsk.text.toString().trim().lowercase()
            val mode = modeDisplayToCode(etMode.text.toString())
            val dnsInternet = dnsInternetFieldValue()
            ednsValue = ednsFieldValue()
            usocksValue = jalurFieldValue()
            windowValue = jendelaFieldValue()
            modeJalurValue = modeJalurFieldValue()
            operatorValue = operatorFieldValue()
            pendampingValue = swPendamping.isChecked
            appModeValue = appModeFieldValue()
            readGeneralSettingsFromFields()
            if (dnsInternetManualInvalid()) {
                TunnelLog.add("IP DNS untuk aplikasi tidak benar. Periksa lagi di Pengaturan.")
                Toast.makeText(this, "IP DNS tidak benar", Toast.LENGTH_SHORT).show()
                openSettings()
                return@setOnClickListener
            }
            if (appModeValue == "selected" && allowedApps.isEmpty()) {
                TunnelLog.add("Pilih minimal satu aplikasi dulu di Pengaturan.")
                Toast.makeText(this, "Pilih minimal satu aplikasi dulu", Toast.LENGTH_SHORT).show()
                openSettings()
                return@setOnClickListener
            }
            if (dns.isEmpty() || domain.isEmpty() || !isPskHex(psk)) {
                TunnelLog.add("Akun belum lengkap. Tempel link akun dulu.")
                setStatus("Akun belum lengkap", COLOR_OFF)
                return@setOnClickListener
            }
            warnIfAtxt(mode)
            val pidx = applyAccountNameFromField()
            saveFields(dns, domain, psk, mode, dnsInternet, resolver, ednsValue, usocksValue, operatorValue, pendampingValue, windowValue, modeJalurValue)
            // Tulis balik isian (termasuk nama + resolver + DNS
            // internet yang diedit manual) ke profil aktif, supaya
            // tidak hilang saat buka aplikasi lagi / ketuk profil.
            // Dulu cuma kesimpen di SharedPreferences datar, lalu
            // ditimpa profil lama.
            if (pidx >= 0) {
                accounts[pidx] = Acct(
                    accountName, dns, domain, psk, mode,
                    dnsInternet, resolver, ednsValue, usocksValue, operatorValue, pendampingValue,
                    windowValue, modeJalurValue
                )
                saveAccounts()
            }
            // Log WAJIB muncul saat menyambung (fix Daniel yang
            // sempat dibuang salvage): nyalakan lagi bila sempat
            // dimatikan + simpan, tulis baris pertama SEKARANG
            // supaya kegagalan apa pun terlihat, bukan kartu kosong.
            TunnelLog.enabled = true
            if (::swLog.isInitialized && !swLog.isChecked) swLog.isChecked = true
            // Simpan eksplisit: saveFields di atas menulis log_enabled
            // nilai LAMA, dan listener saklar hanya jalan bila keadaan
            // saklar berubah — tanpa ini pref bisa tetap false lalu
            // onResume berikutnya mematikan log lagi.
            getSharedPreferences("embengdns", MODE_PRIVATE).edit()
                .putBoolean("log_enabled", true).apply()
            TunnelLog.add("Menyambung…")
            setStatus("Menghubungkan…", COLOR_WAIT)
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                @Suppress("DEPRECATION")
                startActivityForResult(prepare, 100)
                pendingStart = true
                btnConnect.isEnabled = false
                return@setOnClickListener
            }
            startTunnel(dns, domain, psk, mode, dnsInternet, resolver, ednsValue, usocksValue, windowValue, modeJalurValue)
        }
    }

    /** Buka panel Profiles: geser masuk dari kiri + latar gelap. */
    private fun openProfiles() {
        if (profilesOpen) return
        profilesOpen = true
        scrimProfiles.alpha = 0f
        scrimProfiles.visibility = View.VISIBLE
        scrimProfiles.animate().alpha(1f).setDuration(200).start()
        panelProfiles.visibility = View.VISIBLE
        panelProfiles.post {
            panelProfiles.translationX = -panelProfiles.width.toFloat()
            panelProfiles.animate().translationX(0f).setDuration(220).start()
        }
    }

    /** Tutup panel Profiles: geser keluar ke kiri + latar memudar. */
    private fun closeProfiles() {
        if (!profilesOpen) return
        profilesOpen = false
        scrimProfiles.animate().alpha(0f).setDuration(200)
            .withEndAction { scrimProfiles.visibility = View.GONE }.start()
        val w = panelProfiles.width.toFloat()
        if (w <= 0f) {
            panelProfiles.visibility = View.GONE
        } else {
            panelProfiles.animate().translationX(-w).setDuration(200)
                .withEndAction { panelProfiles.visibility = View.GONE }.start()
        }
    }

    /** Buka panel Pengaturan: geser masuk dari kanan + latar gelap. */
    private fun openSettings() {
        if (settingsOpen) return
        settingsOpen = true
        scrimSettings.alpha = 0f
        scrimSettings.visibility = View.VISIBLE
        scrimSettings.animate().alpha(1f).setDuration(200).start()
        panelSettings.visibility = View.VISIBLE
        panelSettings.post {
            panelSettings.translationX = panelSettings.width.toFloat()
            panelSettings.animate().translationX(0f).setDuration(220).start()
        }
    }

    /** Tutup panel Pengaturan: geser keluar ke kanan + latar memudar. */
    private fun closeSettings() {
        if (!settingsOpen) return
        settingsOpen = false
        scrimSettings.animate().alpha(0f).setDuration(200)
            .withEndAction { scrimSettings.visibility = View.GONE }.start()
        val w = panelSettings.width.toFloat()
        if (w <= 0f) {
            panelSettings.visibility = View.GONE
        } else {
            panelSettings.animate().translationX(w).setDuration(200)
                .withEndAction { panelSettings.visibility = View.GONE }.start()
        }
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        when {
            settingsOpen -> closeSettings()
            profilesOpen -> closeProfiles()
            else -> super.onBackPressed()
        }
    }

    private fun setStatus(text: String, colorRes: Int) {
        tvStatus.text = text
        tvStatusDot.setTextColor(themeColor(colorRes))
        // Keadaan visual tombol lingkaran + cincinnya mengikuti
        // status: oranye = siap sambung (SAMBUNGKAN), kuning =
        // menyambung, hijau = terhubung (keduanya PUTUSKAN).
        // Perilaku sambung/putus tidak berubah, ini warna saja.
        val btnColorRes = when (colorRes) {
            COLOR_ON -> R.color.embeng_status_on
            COLOR_WAIT -> R.color.embeng_status_wait
            else -> R.color.embeng_accent
        }
        (btnConnect as? MaterialButton)?.backgroundTintList =
            ColorStateList.valueOf(themeColor(btnColorRes))
        if (::ringConnect.isInitialized) {
            ringConnect.backgroundTintList =
                ColorStateList.valueOf(themeColor(btnColorRes))
        }
    }

    /** Bersihkan isian domain: potong sisa tempelan sesudah '&'
     *  (mis. domain yang nyangkut '&' di ujung dari potongan link),
     *  buang spasi, kecilkan huruf. */
    private fun cleanDomainInput(raw: String): String =
        raw.trim().substringBefore('&').trim().trimEnd('.').lowercase()

    /**
     * Ambil nama dari kolom Nama akun dan jadikan nama akun aktif.
     * Kosong = bawaan netral "Embeng" (link hasil bagikan selalu
     * bernama). Mengembalikan indeks akun terpilih menurut nama
     * LAMA (sebelum ganti nama), atau -1. Bila nama baru sudah
     * dipakai akun lain, nama lama dipertahankan dan kolom
     * dikembalikan — mencegah satu akun menimpa akun lain.
     */
    private fun applyAccountNameFromField(): Int {
        val old = accountName
        val new = etAccountName.text.toString().trim().ifEmpty { "Embeng" }
        val pidx = accounts.indexOfFirst { it.name == old }
        if (new != old && accounts.any { it.name == new }) {
            etAccountName.setText(old.ifEmpty { "Embeng" })
            return pidx
        }
        accountName = new
        if (etAccountName.text.toString().trim() != new) etAccountName.setText(new)
        return pidx
    }

    /**
     * Tombol SIMPAN di Profiles: simpan isian manual ke akun
     * terpilih + pref datar persis jalur SAMBUNGKAN, TANPA
     * menyambungkan — supaya edit manual langsung ikut saat ikon
     * bagikan ditekan (share membagikan data tersimpan).
     * Validasi ringan: DNS format host:port (tanpa port dilengkapi
     * :53), domain bersih, psk 64 hex. Nilai bersih ditulis
     * balik ke kolomnya supaya yang terlihat = yang tersimpan.
     */
    private fun saveProfileFromFields() {
        var dns = etDns.text.toString().trim().substringBefore('&').trim()
        val resolver = resolverFieldValue()
        val domain = cleanDomainInput(etDomain.text.toString())
        val psk = etPsk.text.toString().trim().lowercase()
        val mode = modeDisplayToCode(etMode.text.toString())
        val dnsInternet = dnsInternetFieldValue()
        if (dns.isNotEmpty() && ':' !in dns) dns = "$dns:53"
        val dnsOk = dns.matches(Regex("[A-Za-z0-9.-]+:[0-9]{1,5}")) &&
            (dns.substringAfter(':').toIntOrNull() ?: 0) in 1..65535
        val domainOk = domain.matches(
            Regex("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+"))
        val pskOk = isPskHex(psk)
        if (!dnsOk || !domainOk || !pskOk) {
            TunnelLog.add("Akun belum lengkap. Periksa lagi isiannya.")
            Toast.makeText(this, "Akun belum lengkap", Toast.LENGTH_SHORT).show()
            return
        }
        val wantedName = etAccountName.text.toString().trim().ifEmpty { "Embeng" }
        if (wantedName != accountName && accounts.any { it.name == wantedName }) {
            Toast.makeText(this, "Nama sudah dipakai akun lain", Toast.LENGTH_SHORT).show()
            return
        }
        if (dnsInternetManualInvalid()) {
            TunnelLog.add("IP DNS untuk aplikasi tidak benar. Periksa lagi di Pengaturan.")
            Toast.makeText(this, "IP DNS tidak benar", Toast.LENGTH_SHORT).show()
            return
        }
        ednsValue = ednsFieldValue()
        usocksValue = jalurFieldValue()
        windowValue = jendelaFieldValue()
        modeJalurValue = modeJalurFieldValue()
        operatorValue = operatorFieldValue()
        pendampingValue = swPendamping.isChecked
        appModeValue = appModeFieldValue()
        readGeneralSettingsFromFields()
        etDns.setText(dns)
        etDomain.setText(domain)
        etPsk.setText(psk)
        val pidx = applyAccountNameFromField()
        saveFields(dns, domain, psk, mode, dnsInternet, resolver,
            ednsValue, usocksValue, operatorValue, pendampingValue, windowValue, modeJalurValue)
        if (pidx >= 0) {
            accounts[pidx] = Acct(
                accountName, dns, domain, psk, mode,
                dnsInternet, resolver, ednsValue, usocksValue, operatorValue, pendampingValue,
                windowValue, modeJalurValue
            )
            saveAccounts()
            refreshProfiles()
        }
        warnIfAtxt(mode)
        Toast.makeText(this, "Tersimpan", Toast.LENGTH_SHORT).show()
    }

    private fun saveFields(dns: String, domain: String, psk: String, mode: String, dnsInternet: String, resolver: String = "", edns: String = "", usocks: String = "", operator: String = "", pendamping: Boolean = false, window: String = "", modejalur: String = "") {
        getSharedPreferences("embengdns", MODE_PRIVATE).edit()
            .putString("dns", dns).putString("domain", domain).putString("psk", psk)
            .putString("mode", mode)
            .putString("dns_internet", dnsInternet)
            .putString("resolver", resolver)
            .putString("edns", normalizeEdns(edns))
            .putString("usocks", normalizeUsocks(usocks))
            .putString("operator", operator)
            .putBoolean("pendamping", pendamping)
            .putString("window", normalizeWindow(window))
            .putString("modejalur", normalizeModeJalur(modejalur))
            .putBoolean("auto_reconnect", autoReconnectValue)
            .putString("reconnect_speed", reconnectSpeedValue)
            .putInt("ping_interval_sec", pingIntervalSec)
            .putInt("ping_fail_limit", pingFailLimit)
            .putBoolean("log_enabled", TunnelLog.enabled)
            .putString("account_name", accountName).apply()
        saveAppWhitelist()
    }

    /**
     * Baca akun yang ditempel pengguna. Paling utama: LINK AKUN embeng://
     * (gaya link vless, isinya SlowDNS + proxy — v2 TANPA user/pass;
     * link lama yang masih memuat &user=/&pass= tetap diterima, tapi
     * kedua parameter itu diabaikan).
     * Cadangan: baris "kunci: nilai" (dns, domain/ns, psk, mode)
     * + tebakan otomatis (psk = hex 64, DNS = alamat IP,
     * domain = kata bertitik bukan IP).
     */
    /** Dialog impor ala v2rayNG: tempel link akun, pencet TAMBAH. */
    private fun showAddAccountDialog() {
        val input = EditText(this).apply {
            hint = "Tempel link akun embeng:// di sini…"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 3
            setPadding(48, 32, 48, 32)
            setTextColor(themeColor(R.color.embeng_text_primary))
            setHintTextColor(themeColor(R.color.embeng_text_muted))
        }
        android.app.AlertDialog.Builder(this)
            .setTitle("Tambah akun")
            .setView(input)
            .setPositiveButton("TAMBAH") { _, _ -> addAccountFromPaste(input.text.toString()) }
            .setNegativeButton("Batal", null)
            .show()
    }

    /** Tempel link akun -> tambah ke daftar profil (ala v2rayNG). */
    private fun addAccountFromPaste(raw: String) {
        if (raw.isBlank()) {
            return
        }
        val found = parseConfig(raw)
        if (found.isEmpty()) {
            TunnelLog.add("Akun tidak terbaca. Periksa lagi link-nya.")
            return
        }
        found["dns"]?.let { etDns.setText(it) }
        // Link sumber kebenaran: tanpa &resolver= berarti Auto,
        // tanpa &mode= berarti Otomatis — bukan mewarisi profil lama.
        setResolverField(found["resolver"] ?: "auto")
        found["domain"]?.let { etDomain.setText(it) }
        found["psk"]?.let { etPsk.setText(it) }
        setModeField(found["mode"] ?: "")
        warnIfAtxt(found["mode"] ?: "")
        // Link adalah sumber kebenaran profil — tanpa &edns= berarti
        // default 4096 (""), BUKAN mewarisi nilai profil lama (bila
        // tidak direset, nilai lama akan menempel ke profil baru).
        ednsValue = normalizeEdns(found["edns"] ?: "")
        setEdnsField(ednsValue)
        // Aturan yang sama untuk parameter Socket UDP di link —
        // tanpa parameter berarti bawaan (""), BUKAN mewarisi
        // pilihan lama. Nilai 1/2/4 tampil apa adanya.
        usocksValue = normalizeUsocks(found["usocks"] ?: "")
        setJalurField(usocksValue)
        // Aturan yang sama untuk Window di link — tanpa
        // parameter berarti Standar (""), BUKAN mewarisi pilihan
        // lama. "standar" juga berarti Standar.
        windowValue = normalizeWindow(found["window"] ?: "")
        setJendelaField(windowValue)
        // Pilihan Operator dan saklar Query pendamping tidak punya
        // parameter link: akun hasil tempel mulai dari Otomatis +
        // saklar mati, bukan mewarisi pilihan profil sebelumnya.
        // Pengguna dapat mengubahnya di Profiles.
        operatorValue = ""
        setOperatorField(operatorValue)
        pendampingValue = false
        swPendamping.isChecked = false
        modeJalurValue = ""
        setModeJalurField(modeJalurValue)
        // Nama dari link (#Nama) mengisi kolom Nama akun; link
        // tanpa nama memakai bawaan netral, bukan nama profil lama.
        accountName = found["name"]?.trim()?.ifEmpty { "Embeng" } ?: "Embeng"
        etAccountName.setText(accountName)
        saveFields(
            etDns.text.toString().trim(), etDomain.text.toString().trim(),
            etPsk.text.toString().trim().lowercase(), modeDisplayToCode(etMode.text.toString()),
            dnsInternetFieldValue(), resolverFieldValue(), ednsValue, usocksValue, operatorValue, pendampingValue,
            windowValue, modeJalurValue
        )
        // Simpan sebagai akun tersimpan (maks 5; nama sama = timpa, baru
        // ke-6 = buang yang paling lama), lalu jadikan akun aktif.
        val acct = Acct(
            accountName.ifEmpty { "Akun 1" },
            etDns.text.toString().trim(), etDomain.text.toString().trim(),
            etPsk.text.toString().trim().lowercase(), modeDisplayToCode(etMode.text.toString()),
            dnsInternetFieldValue(),
            resolverFieldValue(), ednsValue, usocksValue, operatorValue, pendampingValue,
            windowValue, modeJalurValue
        )
        val idx = accounts.indexOfFirst { it.name == acct.name }
        if (idx >= 0) accounts[idx] = acct else {
            if (accounts.size >= 5) accounts.removeAt(0)
            accounts.add(acct)
        }
        saveAccounts()
        refreshProfiles()
        fillFromAccount(acct)
        Toast.makeText(this, "Akun ${acct.name} ditambahkan", Toast.LENGTH_SHORT).show()
        TunnelLog.add("Akun ditambahkan.")
    }

    private fun parseConfig(text: String): Map<String, String> {
        // 1) Link akun embeng://psk@dns:port?domain=..&mode=..&auth=psk#Nama (lama tanpa auth tetap terbaca)
        //    (v2 TANPA user/pass — link lama yang masih memuat &user=/&pass=
        //    tetap diterima, tapi kedua parameter itu diabaikan.)
        Regex("""embeng://[^\s]+""").find(text)?.let { m ->
            try {
                val uri = Uri.parse(m.value)
                val out = mutableMapOf<String, String>()
                uri.userInfo?.let { if (isPskHex(it)) out["psk"] = it.lowercase() }
                uri.host?.let { h ->
                    out["dns"] = if (uri.port > 0) "$h:${uri.port}" else h
                }
                uri.getQueryParameter("domain")?.let { out["domain"] = it }
                uri.getQueryParameter("ns")?.let { out["domain"] = it }
                uri.getQueryParameter("mode")?.let { out["mode"] = it }
                uri.getQueryParameter("resolver")?.let { out["resolver"] = it }
                uri.getQueryParameter("edns")?.let { out["edns"] = it }
                uri.getQueryParameter("usocks")?.let { out["usocks"] = it }
                uri.getQueryParameter("window")?.let { out["window"] = it }
                uri.fragment?.let { if (it.isNotEmpty()) out["name"] = it }
                if (out.isNotEmpty()) return out
            } catch (e: Exception) {
                // link rusak — jatuh ke parser bebas di bawah
            }
        }
        // 2) Baris kunci: nilai / kunci=nilai
        val out = mutableMapOf<String, String>()
        val keyMap = mapOf(
            "dns" to "dns", "nameserver" to "dns", "server" to "dns",
            "domain" to "domain", "ns" to "domain", "nameserverdomain" to "domain",
            "psk" to "psk", "pubkey" to "psk", "key" to "psk", "publickey" to "psk",
            "mode" to "mode", "record" to "mode", "recordtype" to "mode",
            "resolver" to "resolver", "dnsresolver" to "resolver",
            "edns" to "edns", "usocks" to "usocks", "udpsockets" to "usocks",
            "window" to "window"
        )
        val lineRe = Regex("""^\s*([A-Za-z_ ]+?)\s*[:=]\s*(\S+)\s*$""")
        for (line in text.lines()) {
            val m = lineRe.find(line.trim()) ?: continue
            val k = keyMap[m.groupValues[1].lowercase().replace(" ", "")] ?: continue
            out[k] = m.groupValues[2]
        }
        // PSK eksplisit yang bukan tepat 64 hex dibuang, lalu
        // tebakan otomatis di bawah boleh menemukan yang sah.
        out["psk"]?.let { if (!isPskHex(it)) out.remove("psk") else out["psk"] = it.lowercase() }
        // 3) Tebakan otomatis
        if ("psk" !in out) {
            Regex("""\b[0-9a-fA-F]{64}\b""").find(text)?.let { out["psk"] = it.value.lowercase() }
        }
        if ("dns" !in out) {
            Regex("""\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b""").find(text)?.let { out["dns"] = it.value }
        }
        if ("domain" !in out) {
            Regex("""\b([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b""").findAll(text)
                .map { it.value }
                .firstOrNull { it != out["dns"] }
                ?.let { out["domain"] = it }
        }
        return out
    }

    /** Buat link akun embeng:// dari satu profil, lalu salin ke clipboard.
     *  Format v3 PSK: embeng://<psk>@<dns>:<port>?domain=<ns>&mode=<m>&auth=psk#<Nama>
     *  (auth=psk penanda format baru; link lama tanpa auth tetap
     *  terbaca, hex yang sama dipakai sebagai PSK.)
     *  (+ &resolver= dan &edns= bila ada; edns memang tampil di
     *  Pengaturan, jadi menyertakannya menjaga link tetap konsisten.
     *  Pilihan Socket UDP, Jumlah jalur, dan Window
     *  sengaja TIDAK ditulis ke link hasil bagikan: penerima mulai
     *  dari bawaan dan dapat memilih sendiri di Pengaturan.)
     *  TANPA user/pass — proxy v2 tanpa login. */
    private fun shareAccount(a: Acct) {
        val dns = a.dns.trim()
        val domain = a.domain.trim()
        val psk = a.psk.trim().lowercase()
        val mode = a.mode
        val resolver = a.resolver.trim()
        // Hanya nilai sah non-bawaan yang ikut link; nilai lama di
        // luar pilihan (mis. 514) dinormalkan hilang, dan Mode
        // jalur serta Jendela kirim tidak pernah ditulis ke link
        // hasil bagikan.
        val edns = normalizeEdns(a.edns)
        if (dns.isEmpty() || domain.isEmpty() || !isPskHex(psk)) {
            return
        }
        val host = dns.substringBefore(":")
        val port = dns.substringAfter(":", "53")
        val link = Uri.Builder()
            .scheme("embeng")
            .encodedAuthority("$psk@$host:$port")
            .appendQueryParameter("domain", domain)
            .apply { if (mode.isNotEmpty()) appendQueryParameter("mode", mode) }
            .apply { if (resolver.isNotEmpty()) appendQueryParameter("resolver", resolver) }
            .apply { if (edns.isNotEmpty()) appendQueryParameter("edns", edns) }
            .appendQueryParameter("auth", "psk")
            .fragment(a.name.trim().ifEmpty { "Embeng" })
            .build().toString()
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("Akun EmbengDNS", link))
        TunnelLog.add("Link akun disalin ke clipboard.")
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 100 && resultCode == RESULT_OK && pendingStart) {
            pendingStart = false
            btnConnect.isEnabled = true
            startTunnel(
                etDns.text.toString().trim(), etDomain.text.toString().trim(),
                etPsk.text.toString().trim().lowercase(), modeDisplayToCode(etMode.text.toString()),
                dnsInternetFieldValue(), resolverFieldValue(), ednsValue, usocksValue,
                windowValue, modeJalurValue
            )
        } else if (requestCode == 100 && pendingStart) {
            pendingStart = false
            btnConnect.isEnabled = true
            setStatus("Belum terhubung", COLOR_OFF)
        }
    }

    override fun onResume() {
        super.onResume()
        // Sinkronkan ulang log (regresi 2026-12-15: saklar nyala
        // tapi log tidak muncul): listener/enabled/teks dipasang
        // lagi dari sumber kebenaran tiap layar kembali terlihat,
        // jadi activity yang dibuat ulang atau listener yang
        // terlepas di onDestroy tidak membuat log bisu.
        if (::tvLog.isInitialized && ::swLog.isInitialized) {
            // JANGAN timpa TunnelLog.enabled dari pref di sini: pref
            // bisa basi (saveFields menulis nilai lama sebelum log
            // dipaksa nyala saat menyambung), dan menimpanya mematikan
            // log yang sedang jalan tiap layar kembali terlihat
            // (mis. sesudah dialog izin VPN). Sumber kebenaran selama
            // proses hidup = TunnelLog.enabled; pref hanya dibaca
            // sekali di onCreate. Versi Daniel yang log-nya muncul
            // tidak punya persistensi ini sama sekali.
            if (swLog.isChecked != TunnelLog.enabled)
                swLog.isChecked = TunnelLog.enabled
            installLogListener()
        }
        // Tombol terkunci hanya selama menunggu jawaban dialog izin VPN.
        btnConnect.isEnabled = !pendingStart
        // Samakan status layar dengan mesin VPN (lihat reconcileUiState),
        // lalu nyalakan rekonsiliasi berkala selama layar terlihat.
        reconcileUiState()
        startReconcileLoop()
    }

    override fun onPause() {
        // Berhenti cek berkala saat layar tidak terlihat (mis. dialog
        // izin VPN tampil) supaya tidak bocor / tidak balapan.
        stopReconcileLoop()
        super.onPause()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean("pendingStart", pendingStart)
        outState.putBoolean("running", running)
        outState.putLong("lastStartTunnelMs", lastStartTunnelMs)
    }

    /**
     * Samakan status layar dengan mesin VPN — SATU logika untuk onResume
     * dan rekonsiliasi berkala (dipakai juga tiap ~2 dtk selama resumed).
     * - Service jalan + layar belum: tempel (running=true, "PUTUSKAN",
     *   loop ping). Jangan tempel bila STOP baru saja diminta (<3 dtk):
     *   isRunning masih true sesaat sementara service sedang berhenti.
     * - Service mati + layar jalan: reset — TAPI jangan langsung bila
     *   startTunnel baru dipanggil (<3 dtk): service mungkin belum
     *   selesai onStartCommand (balapan fresh install sesudah dialog
     *   izin VPN). Re-cek berkala yang akan datang yang memutuskan:
     *   reset hanya bila isRunning MASIH false sesudah masa tenggang.
     * - Service jalan + layar jalan + loop ping mati: hidupkan loop lagi.
     */
    private fun reconcileUiState() {
        if (EmbengVpnService.isRunning && !running) {
            if (System.currentTimeMillis() - lastStopRequestMs < 3000) return
            running = true
            btnConnect.text = "PUTUSKAN"
            setStatus("Menghubungkan…", COLOR_WAIT)
            startPingLoop()
        } else if (!EmbengVpnService.isRunning && running) {
            if (System.currentTimeMillis() - lastStartTunnelMs < 3000) {
                // Baru saja diminta start — jangan reset dulu.
                return
            }
            running = false
            stopPingLoop()
            btnConnect.text = "SAMBUNGKAN"
            setStatus("Belum terhubung", COLOR_OFF)
        } else if (EmbengVpnService.isRunning && running && pingRunnable == null) {
            // Loop ping mati tanpa sepengetahuan activity (kill-switch
            // di Runnable / jalur retry) sementara service masih jalan:
            // hidupkan lagi supaya status + ping kembali bergerak.
            // startPingLoop() aman dipanggil ulang: ia memberhentikan
            // loop lama dulu (yang di sini sudah null).
            startPingLoop()
        }
    }

    private fun startReconcileLoop() {
        stopReconcileLoop()
        val r = object : Runnable {
            override fun run() {
                reconcileUiState()
                reconcileHandler.postDelayed(this, 2000)
            }
        }
        reconcileRunnable = r
        reconcileHandler.postDelayed(r, 2000)
    }

    private fun stopReconcileLoop() {
        reconcileRunnable?.let { reconcileHandler.removeCallbacks(it) }
        reconcileRunnable = null
    }

    override fun onDestroy() {
        // Hentikan loop ping supaya handler & thread latarnya tidak bocor
        // setelah activity ditutup/dibuat ulang.
        stopPingLoop()
        stopReconcileLoop()
        TunnelLog.listener = null
        super.onDestroy()
    }

    private fun startTunnel(dns: String, domain: String, psk: String, mode: String, dnsInternet: String, resolver: String = "", edns: String = "", usocks: String = "", window: String = "", modejalur: String = "") {
        val intent = Intent(this, EmbengVpnService::class.java).apply {
            action = EmbengVpnService.ACTION_START
            putExtra(EmbengVpnService.EXTRA_DNS, dns)
            putExtra(EmbengVpnService.EXTRA_RESOLVER, resolver)
            putExtra(EmbengVpnService.EXTRA_DOMAIN, domain)
            putExtra(EmbengVpnService.EXTRA_PSK, psk)
            putExtra(EmbengVpnService.EXTRA_MODE, mode)
            putExtra(EmbengVpnService.EXTRA_DNS_INTERNET, dnsInternet)
            putExtra(EmbengVpnService.EXTRA_EDNS, edns)
            putExtra(EmbengVpnService.EXTRA_USOCKS, usocks)
            putExtra(EmbengVpnService.EXTRA_WINDOW, normalizeWindow(window))
            putExtra(EmbengVpnService.EXTRA_MODEJALUR, normalizeModeJalur(modejalur))
            putExtra(EmbengVpnService.EXTRA_Q, operatorDomain())
            putExtra(EmbengVpnService.EXTRA_RECONNECT_SPEED, reconnectSpeedValue)
            putExtra(EmbengVpnService.EXTRA_APP_MODE, appModeValue)
            putStringArrayListExtra(
                EmbengVpnService.EXTRA_ALLOWED_APPS,
                ArrayList(allowedApps.sorted())
            )
        }
        lastStartTunnelMs = System.currentTimeMillis()
        startForegroundService(intent)
        running = true
        btnConnect.isEnabled = true
        btnConnect.text = "PUTUSKAN"
        // Status BUKAN "Terhubung" di sini: baru jadi "Terhubung" bila
        // ping lewat tunnel benar-benar dijawab (lihat startPingLoop).
        setStatus("Menghubungkan…", COLOR_WAIT)
        startPingLoop()
    }

    /**
     * Cek ping berkala LEWAT tunnel (koneksi lokal -> terowongan -> internet):
     * minta halaman 204 kecil dari Google; kalau dijawab, tampilkan ms-nya.
     * Status "Terhubung" MENGIKUTI ping: baru terhubung bila ping dijawab;
     * bila gagal berturut-turut sampai batas pilihan (bawaan 9x,
     * ≈90 detik) tak ada respons, status jadi
     * "Tidak ada internet" — jadi status tidak pernah berbohong lagi.
     * Kalau tunnel pulih, ping yang dijawab mengembalikan "Terhubung".
     */
    private fun startPingLoop() {
        stopPingLoop()
        pingFailures = 0
        pingReconnectSent = false
        lastDiag = ""
        tvPing.text = "Ping: mengecek…"
        val r = object : Runnable {
            override fun run() {
                if (!running) return
                if (!pingInFlight.compareAndSet(false, true)) {
                    pingHandler.postDelayed(this, pingIntervalSec * 1000L)
                    return
                }
                Thread {
                    val ms = try { measurePingMs() } finally { pingInFlight.set(false) }
                    // Kalau ping gagal, cek terpisah: port terowongan (18080) buka?
                    // Port lokal (11080) buka? Biar ketahuan rusaknya di mana.
                    var diag = ""
                    if (ms < 0) {
                        val dnsOk = isPortOpen(EmbengVpnService.EMBENG_LOCAL_PORT)
                        val socksOk = isPortOpen(EmbengVpnService.SOCKS_PORT)
                        diag = when {
                            !dnsOk -> "DNS mati"
                            !socksOk -> "DNS ok, koneksi lokal mati"
                            else -> "DNS ok, koneksi lokal ok, internet mati"
                        }
                    }
                    runOnUiThread {
                        if (running) {
                            if (ms >= 0) {
                                pingFailures = 0
                                pingReconnectSent = false
                                lastDiag = ""
                                tvPing.text = "Ping: $ms ms"
                                setStatus("Terhubung", COLOR_ON)
                            } else if (!EmbengVpnService.isConnected) {
                                // Masih menyambung/retry: ping memang
                                // belum bisa dijawab — kegagalan fase
                                // ini JANGAN dihitung. Dulu hitungan
                                // menumpuk selama handshake AAAA yang
                                // lama, lalu satu kegagalan pertama
                                // sesudah terhubung langsung memicu
                                // sambung ulang dan memutus koneksi
                                // yang baru jadi (lapangan PR #8).
                                pingFailures = 0
                                pingReconnectSent = false
                                tvPing.text = "Ping: tidak ada respons"
                                val phase = EmbengVpnService.connectPhase
                                setStatus(
                                    if (phase.isEmpty()) "Menghubungkan…"
                                    else "Menghubungkan… $phase",
                                    COLOR_WAIT
                                )
                            } else {
                                pingFailures++
                                tvPing.text = "Ping: tidak ada respons"
                                // Tulis ke log hanya kalau diagnosanya berubah,
                                // biar log tidak penuh dengan baris yang sama.
                                // Perbaikan cek80 #1 (bonus): jangan catat
                                // "Diagnosa: …" selama status masih
                                // "Menghubungkan…" — 11080 memang belum naik
                                // (baru naik di Cek 3/3), jadi baris itu
                                // hanya membingungkan saat Cek belum selesai
                                // (diagnosa #80 §3: "DNS ok, koneksi lokal
                                // mati" itu WAJAR selama Cek 2/3, bukan
                                // gejala rusak). Diagnosa baru dicatat
                                // sesudah terhubung, saat ia benar-benar
                                // berarti (internet mati padahal tunnel
                                // sudah naik). lastDiag hanya diperbarui
                                // saat benar-benar dicatat, supaya diagnosa
                                // yang muncul saat menyambung tetap tercatat
                                // sekali sesudah terhubung.
                                if (diag.isNotEmpty() && diag != lastDiag && EmbengVpnService.isConnected) {
                                    TunnelLog.add("Internet tidak ada respons.")
                                    lastDiag = diag
                                }
                                if (pingFailures >= pingFailLimit) setStatus("Tidak ada internet", COLOR_OFF)
                                else {
                                    // Terowongan sudah naik (Cek 1-3 lolos,
                                    // isConnected true) tapi ping HTTP belum
                                    // dijawab. Di by.U ping sering gagal
                                    // walau internet jalan, jadi status
                                    // ngikutin terowongan, bukan ping —
                                    // angka ping di tvPing tetap jujur
                                    // ("tidak ada respons") kalau gagal.
                                    setStatus("Terhubung", COLOR_ON)
                                }
                                if (pingFailures >= pingFailLimit && !pingReconnectSent && autoReconnectValue) {
                                    // Internet sudah mati sampai batas cek — jangan
                                    // cuma ganti status: minta service sambung
                                    // ulang otomatis lewat flag (dibaca loop
                                    // runTunnel; menghormati backoff 1–30 dtk).
                                    // Hanya sekali per episode; flag dibersihkan
                                    // service saat koneksi baru berhasil /
                                    // saat bertindak.
                                    pingReconnectSent = true
                                    EmbengVpnService.reconnectRequested = true
                                    TunnelLog.add("Internet tidak ada respons — sambung ulang otomatis.")
                                }
                            }
                        }
                    }
                }.start()
                pingHandler.postDelayed(this, pingIntervalSec * 1000L)
            }
        }
        pingRunnable = r
        // Ping pertama LANGSUNG dicek (dulu nunggu 3 detik): koneksi lokal sudah
        // naik saat loop ini mulai, jadi GET pertama bisa jalan sekarang —
        // status "Terhubung" + angka ping muncul ~3 detik lebih cepat.
        pingHandler.post(r)
    }

    /** Cek cepat (maks 0,5 detik) apakah satu port lokal sedang buka. */
    private fun isPortOpen(port: Int): Boolean {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", port), 500)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun stopPingLoop() {
        pingRunnable?.let { pingHandler.removeCallbacks(it) }
        pingRunnable = null
        if (::tvPing.isInitialized) tvPing.text = "Ping: —"
    }

    private fun measurePingMs(): Long {
        val t0 = System.currentTimeMillis()
        return try {
            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", EmbengVpnService.SOCKS_PORT))
            val conn = URL("http://connectivitycheck.gstatic.com/generate_204")
                .openConnection(proxy) as HttpURLConnection
            // Tunnel SlowDNS lambat (tiap paket bisa ~1-2 detik), jadi
            // timeout harus longgar — kalau tidak, ping selalu gagal
            // dan status tidak pernah jadi "Terhubung" walau terowongan sudah masuk.
            conn.connectTimeout = 15_000
            conn.readTimeout = 15_000
            conn.useCaches = false
            val code = conn.responseCode
            conn.disconnect()
            if (code in 200..399) System.currentTimeMillis() - t0 else -1
        } catch (e: Exception) {
            -1
        }
    }

    companion object {
        // Resource warna titik status; nilainya berpasangan di
        // values (terang) dan values-night (gelap). Makna warnanya
        // sama: mati / menunggu / terhubung.
        private val COLOR_OFF = R.color.embeng_status_off
        private val COLOR_WAIT = R.color.embeng_status_wait
        private val COLOR_ON = R.color.embeng_status_on
    }
}
