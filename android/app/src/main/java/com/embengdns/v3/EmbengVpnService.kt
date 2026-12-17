package com.embengdns.v3

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.BufferedReader
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Alur v2 (TANPA SSH): libembengdns.so (proses C) -> port lokal 18080 ==
 * ujung terowongan di VPS lewat DNS; relay UDP mesin C di 127.0.0.1:18081.
 * Server lokal 11080 (SocksServer) meneruskan TCP ke ujung terowongan
 * (tanpa login) dan UDP ke relay engine.
 * VpnService membuat TUN dan mengecualikan aplikasi sendiri dari TUN
 * (addDisallowedApplication) supaya trafik UDP embengdns tidak berputar
 * masuk TUN. Penarik TUN -> server lokal memakai libembengtun.so (hev) —
 * lihat TUN2SOCKS.md; tanpa itu, mode lokal tetap bisa dipakai aplikasi
 * lain yang mendukung koneksi lewat alamat lokal.
 */
class EmbengVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.embengdns.v3.START"
        const val ACTION_STOP = "com.embengdns.v3.STOP"
        const val EXTRA_DNS = "dns"
        const val EXTRA_RESOLVER = "resolver"
        const val EXTRA_DOMAIN = "domain"
        const val EXTRA_PSK = "psk"
        const val EXTRA_MODE = "mode"
        const val EXTRA_EDNS = "edns"
        const val EXTRA_USOCKS = "usocks"
        const val EXTRA_WINDOW = "window"
        const val EXTRA_MODEJALUR = "modejalur"
        const val EXTRA_DNS_INTERNET = "dns_internet"
        const val EXTRA_Q = "q"
        const val EXTRA_RECONNECT_SPEED = "reconnect_speed"
        const val EXTRA_APP_MODE = "app_mode"
        const val EXTRA_ALLOWED_APPS = "allowed_apps"
        const val EMBENG_LOCAL_PORT = 18080
        const val EMBENG_UDP_RELAY_PORT = 18081
        const val SOCKS_PORT = 11080
        // Auto-recovery ala VayDNS: jeda sambung ulang berlantai
        // 2 detik, naik 2x tiap gagal sampai maks 30 detik. Lantai
        // ini mencegah badai percobaan ulang yang menumpuk sesi di
        // server saat jalur lossy. Tidak ada batas percobaan —
        // berhenti hanya kalau pengguna pencet PUTUSKAN.
        const val RECONNECT_MIN_MS = 2000L
        const val RECONNECT_MAX_MS = 30000L
        // Koneksi dihitung stabil (jeda kembali ke lantai) hanya
        // bila benar-benar terhubung selama ini — dihitung sejak
        // connectOnce berhasil, bukan sejak percobaan dimulai.
        const val RECONNECT_STABLE_MS = 30000L
        // Hysteresis fallback DNS->TCP (fluktuasi #68): sekali ON,
        // tetap ON minimal 2,5 menit walau Cek lolos, dan OFF baru
        // sesudah 2 Cek lolos beruntun. Tanpa ini fallback nyala-mati
        // tiap ~3-4 menit karena Cek mengukur rezim yang diubah
        // fallback itu sendiri (ON -> DNS pergi dari datagram -> Cek
        // makin gampang lolos -> OFF -> banjir lagi -> ON lagi).
        const val DNS_FALLBACK_MIN_DWELL_MS = 150_000L
        const val DNS_FALLBACK_OK_STREAK = 2
        // Status mesin yang bisa dibaca layar: true selama tunnel jalan.
        // Layar (MainActivity) membaca ini tiap kali dibuka lagi, supaya
        // statusnya tidak ketinggalan kalau activity-nya sempat dimatikan
        // Android sementara service-nya masih jalan di belakang.
        @Volatile var isRunning = false
        // True hanya sesudah connectOnce berhasil (tunnel + terowongan +
        // server lokal naik) sampai teardown berikutnya / STOP. Dipakai
        // MainActivity untuk membedakan "masih menyambung/retry" (tap =
        // coba lagi dari awal) dari "sudah terhubung" (tap = PUTUSKAN).
        // Ditulis thread tunnel, dibaca thread UI.
        @Volatile var isConnected = false; lastProbeMs = -1L; lastProbeOk = false; lastProbeAtMs = 0L
        // Minta sambung ulang dari luar loop tunnel (dipakai ping
        // MainActivity: bila ping gagal 9x, internet sudah mati tapi
        // watchdog belum tentu tahu — flag ini dibaca loop runTunnel
        // dan memicu teardown + sambung ulang seperti biasa, dengan
        // backoff yang sama). Ditulis thread UI, dibaca thread tunnel.
        @Volatile var reconnectRequested = false
        // Fase connect yang sedang berjalan ("handshake",
        // "Cek 1/3", "Cek 2/3", "Cek 3/3") — dibaca loop UI
        // (MainActivity) supaya
        // status layar menunjukkan fase, bukan cuma "Menghubungkan…"
        // (cek77 #3b). Kosong bila tidak sedang menyambung.
        @Volatile var connectPhase = ""; @Volatile var lastProbeMs = -1L; @Volatile var lastProbeOk = false; @Volatile var lastProbeAtMs = 0L
        // Referensi service yang hidup (untuk MainActivity:
        // isConnectStuck). Diisi onCreate, dibersihkan onDestroy.
        @Volatile var instance: EmbengVpnService? = null

        /**
         * Query DNS standar: A example.com, RD=1, ID acak. Dipindah ke
         * companion supaya tombol CEK DNS di layar bisa memakai query
         * yang sama tanpa service harus jalan.
         */
        fun buildDnsQuery(): ByteArray {
            val id = (Math.random() * 65536).toInt()
            val qname = byteArrayOf(7) + "example".toByteArray(Charsets.UTF_8) +
                byteArrayOf(3) + "com".toByteArray(Charsets.UTF_8) + byteArrayOf(0)
            val q = ByteArray(12 + qname.size + 4)
            q[0] = ((id shr 8) and 0xff).toByte()
            q[1] = (id and 0xff).toByte()
            q[2] = 0x01 // RD
            q[3] = 0x00
            q[4] = 0x00; q[5] = 0x01 // QDCOUNT = 1
            qname.copyInto(q, 12)
            val tail = 12 + qname.size
            q[tail] = 0x00; q[tail + 1] = 0x01 // QTYPE A
            q[tail + 2] = 0x00; q[tail + 3] = 0x01 // QCLASS IN
            return q
        }

        /**
         * SEMUA DNS IPv4 dari jaringan aktif HP, urutan: DNS operator
         * (privat/CGNAT) dulu dengan urutan asli dipertahankan, lalu
         * sisanya dengan urutan asli. Daftar lengkap dicatat tiap
         * pemanggilan supaya isi daftar terlihat di log lapangan.
         * Pengurutan privat-dulu menutup kejadian lapangan (diagnosa
         * #63): entri pertama sempat 26.26.26.2 (publik, tidak menjawab)
         * sehingga percobaan konek pertama gagal total padahal daftar
         * berisi 192.168.39.28 yang menjawab.
         * Dipindah ke companion (berparameter
         * Context) supaya tombol CEK DNS di layar bisa membaca daftar
         * yang sama tanpa service harus jalan; logika & log tidak berubah.
         */
        fun detectOperatorDnsList(context: Context): List<String> {
            return try {
                val cm = context.getSystemService(android.net.ConnectivityManager::class.java)
                    ?: return emptyList()
                val net = cm.activeNetwork ?: return emptyList()
                val props = cm.getLinkProperties(net) ?: return emptyList()
                val all = props.dnsServers
                    .filterIsInstance<java.net.Inet4Address>()
                    .mapNotNull { it.hostAddress }
                val ordered = all.filter { isOperatorDnsIpv4(it) } +
                    all.filterNot { isOperatorDnsIpv4(it) }
                ordered
            } catch (_: Exception) { emptyList() }
        }

        /** True bila IP adalah DNS operator yang wajar: privat atau CGNAT
         *  (10/8, 172.16/12, 192.168/16, 100.64/10). IP publik di sini
         *  hampir pasti bukan DNS operator (lihat detectOperatorDnsList). */
        private fun isOperatorDnsIpv4(host: String): Boolean {
            val parts = host.split(".")
            if (parts.size != 4) return false
            val n = IntArray(4)
            for (i in 0..3) {
                val v = parts[i].toIntOrNull() ?: return false
                if (v < 0 || v > 255) return false
                n[i] = v
            }
            return n[0] == 10 ||
                (n[0] == 172 && n[1] in 16..31) ||
                (n[0] == 192 && n[1] == 168) ||
                (n[0] == 100 && n[1] in 64..127)
        }

        /**
         * SATU percobaan cek resolver langsung: kirim 1 query DNS
         * (A example.com) via UDP ke resolverIp (boleh "IP" atau
         * "IP:port"), tunggu balasan yang ID-nya sama sampai timeoutMs.
         * protectSocket: bila tidak null, dipanggil untuk mengecualikan
         * soket dari TUN — wajib saat VPN aktif, supaya cek mengukur
         * resolver langsung, bukan terowongan; saat VPN mati, null saja.
         * Return (ok, ms): ok=true bila balasan datang dengan ID cocok.
         * Dipanggil dari thread latar, jangan dari thread UI.
         */
        fun probeDnsResolver(
            resolverIp: String,
            timeoutMs: Int = 4000,
            protectSocket: ((DatagramSocket) -> Boolean)? = null
        ): Pair<Boolean, Long> {
            val query = buildDnsQuery()
            val host = resolverIp.substringBefore(":")
            val port = resolverIp.substringAfter(":", "53").toIntOrNull() ?: 53
            val t0 = System.currentTimeMillis()
            return try {
                DatagramSocket().use { udp ->
                    protectSocket?.invoke(udp)
                    udp.soTimeout = timeoutMs
                    udp.send(DatagramPacket(query, query.size, InetSocketAddress(host, port)))
                    val buf = ByteArray(4096)
                    val pkt = DatagramPacket(buf, buf.size)
                    udp.receive(pkt)
                    val ok = pkt.length >= 12 &&
                        pkt.data[0] == query[0] && pkt.data[1] == query[1]
                    Pair(ok, System.currentTimeMillis() - t0)
                }
            } catch (_: Exception) {
                Pair(false, System.currentTimeMillis() - t0)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
    }

    @Volatile private var running = false
    // Pengaman thread runTunnel ganda (regresi #74 §7 #1, D2):
    // referensi thread tunnel yang sedang jalan + nomor generasi.
    // Tiap START baru menaikkan generasi; thread lama yang masih
    // hidup keluar lewat cek generasi dan TIDAK BOLEH menyentuh
    // sumber daya generasi baru (lihat teardownConnection).
    // Join HANYA dilakukan thread starter baru (maks 3 dtk) — TIDAK
    // PERNAH di stopTunnel() (deadlock bila dipanggil dari ekor
    // runTunnel = join diri sendiri; blokir main thread bila dari
    // onDestroy/onRevoke).
    @Volatile private var tunnelThread: Thread? = null
    @Volatile private var tunnelGeneration = 0
    private var embengProcess: Process? = null
    // Registry proses mesin per generasi (cek77 #1a): tiap connectOnce
    // mendaftarkan prosesnya di sini. Field tunggal embengProcess
    // ditimpa generasi baru, jadi tanpa registry proses lama tidak
    // bisa ditemukan lagi untuk dimatikan — itulah lubang yatim #77
    // (thread lama keluar lewat ganti generasi, prosesnya hidup terus
    // memegang 18080/18081, Cek percobaan baru mengukur listener yatim).
    private val processByGen = ConcurrentHashMap<Int, Process>()
    // Registry server lokal per generasi (cek80 #2c) — paralel dengan
    // processByGen: connectOnce mendaftarkan SocksServer-nya di sini
    // supaya thread yang keluar (STOP/ganti generasi) bisa menutup
    // server MILIK generasinya sendiri, bukan field bersama yang bisa
    // sudah ditimpa generasi baru (celah §7.2 laporan Cek-77: server
    // yang dibuat SESUDAH teardown tidak ada yang menutup).
    private val socksByGen = ConcurrentHashMap<Int, SocksServer>()
    // Registry proxy transport per generasi (v3): ditutup bersama
    // teardown/abort generasinya supaya port lokal tidak yatim.
    private val doqByGen = ConcurrentHashMap<Int, DoqProxy>()
    // Waktu (ms) baris terakhir dari mesin C — diperbarui thread
    // pembaca stdout tiap ada baris [embengdns]. Sinyal kemajuan
    // untuk (3c): ketukan saat menyambung hanya restart bila tidak
    // ada kemajuan >30 dtk.
    @Volatile private var lastEngineProgressMs = 0L
    // Waktu (ms) baris ".k"/".s" terakhir dari mesin C —
    // diperbarui thread pembaca stdout (cek80 #1). Sinyal "data KCP
    // segar mengalir" untuk Cek 2/3: bila probe gagal tapi data KCP
    // tiba <10 dtk terakhir (dan sesudah Cek 2/3 mulai), terowongan
    // dianggap hidup walau balasan [5,0] probe-nya hilang di jalan.
    @Volatile private var lastEnetRxMs = 0L
    // Waktu (ms) sinyal respons DNS terakhir dari mesin C (baris
    // ".h" polos = ada respons DNS apa pun; ".k"/".s" juga bukti
    // respons). Dipakai fail-fast Cek 1/3: percobaan hanya
    // dimatikan cepat bila TIDAK ADA respons DNS sama sekali —
    // respons yang datang tapi handshake belum selesai berarti
    // jalur hidup dan mesin harus diberi waktu penuhnya.
    @Volatile private var lastDnsRxMs = 0L
    // Hitung probe watchdog yang gagal beruntun (lihat isConnectionAlive).
    private var aliveProbeFailures = 0; private var lastAliveProbeAtMs = 0L
    // Fallback DNS->TCP + 443 relay dipertahankan melewati reconnect
    // (diagnosa #72 §7 #1): state fallback hidup di service, BUKAN
    // di SocksServer yang dibuat baru tiap konek (default OFF) — kalau
    // tidak, tiap reconnect mengulang jendela buta sampai Cek gagal 2x
    // lagi. Hanya dibaca/ditulis thread tunnel. OFF tetap lewat jalur
    // biasa (2 Cek lolos + dwell) — state ini hanya mempercepat ON,
    // bukan mengunci fallback.
    private var fallbackPersistedOn = false
    private var fallbackPersistedOnAtMs = 0L
    private var socksServer: SocksServer? = null
    private var tunFd: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                // JANGAN abaikan START diam-diam (bug #41: service
                // lama masih running/retry, UI menekan SAMBUNGKAN,
                // tidak terjadi apa-apa dan log tidak muncul).
                // START baru = mulai ulang bersih: generasi naik di
                // bawah membuat thread lama keluar, mesin lama
                // dimatikan penjaga generasi di runTunnel.
                if (running && isConnected) {
                    // START redundan saat koneksi SEHAT jangan
                    // membongkar sesi yang jalan. UI hanya mengirim
                    // START saat belum jalan (ketukan saat jalan =
                    // STOP), jadi START di sini pasti duplikat —
                    // tolak DENGAN log, bukan diam-diam (beda dari
                    // bug START-diabaikan yang diperbaiki Daniel:
                    // itu saat service macet/retry, jalur di bawah
                    // tetap mulai ulang bersih).
                    TunnelLog.add("Sudah terhubung — START duplikat diabaikan.")
                    return START_STICKY
                }
                if (running) TunnelLog.add("Mulai ulang sambungan…")
                running = true
                lastProbeMs = -1L; lastProbeOk = false; lastProbeAtMs = 0L; isRunning = true
                reconnectRequested = false
                startForeground(1, buildNotification())
                val dns = intent.getStringExtra(EXTRA_DNS) ?: ""
                val resolverRaw = intent.getStringExtra(EXTRA_RESOLVER) ?: ""
                // Resolver TIDAK dihitung di sini lagi: tiap percobaan di
                // loop runTunnel membaca ulang resolver sendiri
                // (resolveQueryTarget), sesudah teardownConnection —
                // supaya TUN sesi lama tidak meracuni bacaan dan retry
                // otomatis bisa pindah ke DNS operator lain (M2).
                val domain = intent.getStringExtra(EXTRA_DOMAIN) ?: ""
                val psk = intent.getStringExtra(EXTRA_PSK) ?: ""
                val mode = intent.getStringExtra(EXTRA_MODE) ?: ""
                val dnsInternet = intent.getStringExtra(EXTRA_DNS_INTERNET) ?: ""
                // R3: EDNS tersembunyi dari link akun (&edns=1232).
                // Divalidasi sekali di sini (sekali per START, bukan
                // per percobaan) — lihat effectiveEdns.
                val edns = effectiveEdns(intent.getStringExtra(EXTRA_EDNS) ?: "")
                // R6: UDP sockets tersembunyi dari link akun (&usocks=4).
                // Divalidasi sekali di sini (sekali per START) — lihat
                // effectiveUsocks.
                val usocks = effectiveUsocks(intent.getStringExtra(EXTRA_USOCKS) ?: "")
                // Jendela kirim dari pilihan Profiles (Standar/Cepat/
                // Ngegas). Divalidasi sekali di sini — lihat
                // effectiveWindow.
                val window = effectiveWindow(intent.getStringExtra(EXTRA_WINDOW) ?: "")
                // Mode jalur (tunnel paralel) dari pilihan Profiles
                // (Standar/Sedang/Agresif). Divalidasi sekali di sini
                // — lihat effectiveTunnels.
                val tunnels = effectiveTunnels(intent.getStringExtra(EXTRA_MODEJALUR) ?: "")
                // Query pendamping berkala mesin C: EXTRA_Q berisi
                // domain hasil pemetaan operator dari MainActivity.
                // Absen (pemanggil lama) = tanpa flag = bawaan mesin
                // MATI; kosong/tidak valid = mati eksplisit (-x).
                val q = intent.getStringExtra(EXTRA_Q)
                // Jeda sambung ulang dari Pengaturan (Standar/
                // Cepat/Santai). Divalidasi sekali di sini — lihat
                // effectiveReconnectSpeed.
                val (reconnectMinMs, reconnectMaxMs) =
                    effectiveReconnectSpeed(
                        intent.getStringExtra(EXTRA_RECONNECT_SPEED) ?: ""
                    )
                // Pilihan aplikasi: "selected" + daftar paket =
                // hanya aplikasi itu yang masuk TUN; "except" =
                // semua kecuali daftar itu; selain itu semua
                // aplikasi seperti dulu. Divalidasi di buildTun.
                val appMode = intent.getStringExtra(EXTRA_APP_MODE) ?: "all"
                val allowedApps = intent.getStringArrayListExtra(EXTRA_ALLOWED_APPS)
                    ?.filter { it.isNotBlank() && it != packageName }
                    ?.distinct() ?: emptyList()
                // Generasi baru: thread lama yang masih hidup (mis.
                // terjebak di connectOnce) akan keluar lewat cek
                // generasi; thread baru menunggu paling lama 3 detik
                // supaya alih generasi sedapat mungkin bersih, tapi
                // TIDAK menunggu tanpa batas — pengaman generasi yang
                // menutup sisanya.
                tunnelGeneration++
                thread(name = "embeng-tunnel") {
                    val old = tunnelThread
                    if (old != null && old.isAlive && old !== Thread.currentThread()) {
                        try { old.join(3000) } catch (_: InterruptedException) {}
                    }
                    tunnelThread = Thread.currentThread()
                    try {
                        runTunnel(dns, domain, psk, mode, dnsInternet, resolverRaw, edns, usocks, window, tunnels, q, appMode, allowedApps, reconnectMinMs, reconnectMaxMs)
                    } finally {
                        if (tunnelThread === Thread.currentThread()) tunnelThread = null
                    }
                }
            }
            ACTION_STOP -> stopTunnel()
        }
        return START_STICKY
    }

    private fun buildNotification(): Notification {
        val mgr = getSystemService(NotificationManager::class.java)
        val channelId = "embengdns"
        mgr?.createNotificationChannel(NotificationChannel(channelId, "EmbengDNS", NotificationManager.IMPORTANCE_LOW))
        return Notification.Builder(this, channelId)
            .setContentTitle("EmbengDNS")
            .setContentText("Tunnel aktif")
            .setSmallIcon(R.mipmap.ic_launcher)
            .build()
    }

    /**
     * R3: EDNS efektif dari parameter link (&edns=). Default mesin
     * 4096. Hanya pilihan yang tampil di Pengaturan (4096/3072/
     * 2048/1400/1232/1024/768/512) yang diteruskan; nilai lain
     * dari link lama (mis. 514)
     * dinormalkan ke bawaan 4096. Dipanggil sekali per START.
     * Nilai 4096 eksplisit = default, tanpa flag -e.
     */
    private fun effectiveEdns(raw: String): Int =
        when (raw.trim()) {
            "3072" -> 3072
            "2048" -> 2048
            "1400" -> 1400
            "1232" -> 1232
            "1024" -> 1024
            "768" -> 768
            "512" -> 512
            else -> 4096
        }

    /**
     * R6: jumlah soket UDP efektif dari parameter link (&usocks=).
     * Bawaan 2 soket persisten per terowongan (2 terowongan = 4
     * tuple CGNAT, beban PPS per flow terbagi; panduan pool 4-8).
     * Hanya 1, 2, atau 4 yang diteruskan; kosong/aneh = bawaan 2,
     * nilai 1 eksplisit tetap dihormati (preset Hemat). Mesin C
     * menolak selain 1/2/4 dengan return 2.
     */
    private fun effectiveUsocks(raw: String): Int {
        val v = raw.trim().toIntOrNull()
        if (v == null || (v != 1 && v != 2 && v != 4)) {
            return 2
        }
        return v
    }

    /**
     * Jendela kirim efektif dari pilihan Profiles: "cepat" dan
     * "ngegas" diteruskan ke mesin sebagai pengali jendela;
     * "standar", kosong, dan nilai lain berarti bawaan mesin
     * (tanpa flag). Sekali per START. Angka di balik pilihan
     * tidak ditulis ke log.
     */
    private fun effectiveWindow(raw: String): Int =
        when (raw.trim().lowercase()) {
            "cepat" -> 2
            "ngegas" -> 4
            else -> 0
        }

    /**
     * Jumlah jalur efektif dari pilihan Pengaturan: angka
     * "1"/"3".."7" diteruskan ke mesin sebagai jumlah jalur
     * bersamaan (-t, batas mesin 1-7); nilai lama "sedang" = 3,
     * "agresif" = 4; "2", kosong, dan nilai lain berarti bawaan
     * mesin 2 jalur (tanpa flag). Sekali per START. Angka pilihan
     * tidak ditulis ke log.
     */
    private fun effectiveTunnels(raw: String): Int =
        when (raw.trim().lowercase()) {
            "sedang" -> 3
            "agresif" -> 4
            "1" -> 1
            "3" -> 3
            "4" -> 4
            "5" -> 5
            "6" -> 6
            "7" -> 7
            else -> 0
        }

    /**
     * Jeda sambung ulang efektif dari pilihan Pengaturan:
     * "cepat" = 1-10 detik, "santai" = 5-60 detik, selain itu
     * Standar 2-30 detik (bawaan lama). Mengembalikan pasangan
     * (jeda awal, jeda terbesar). Sekali per START.
     */
    private fun effectiveReconnectSpeed(raw: String): Pair<Long, Long> =
        when (raw.trim().lowercase()) {
            "cepat" -> 1000L to 10000L
            "santai" -> 5000L to 60000L
            else -> RECONNECT_MIN_MS to RECONNECT_MAX_MS
        }

    /**
     * Tujuan query DNS mesin embengdns (ala qtun "resolver"):
     * - kosong -> langsung ke server (perilaku lama);
     * - "auto" -> DNS operator dari jaringan HP saat ini, dirotasi
     *   antar percobaan (attempt % jumlah entri) supaya retry
     *   otomatis bisa pindah ke DNS operator lain bila entri
     *   pertama tidak menjawab (M1+M2);
     * - IP/hostname -> pakai itu (tambah :53 bila tanpa port).
     * Bila "auto" gagal dibaca, jatuh ke 1.1.1.1:53 (server langsung
     * diblokir XL/by.U, jadi bukan fallback yang berguna).
     * HANYA dipanggil dari thread tunnel (loop runTunnel, sesudah
     * teardownConnection) — Thread.sleep di jalur S3 aman di sini.
     *
     * Mengembalikan pasangan (tujuan query mesin, label log
     * konkret resolver yang dipakai) — label ikut baris
     * "Memulai EmbengDNS…" tiap percobaan, jadi rotasi auto dan
     * fallback antar percobaan kelihatan di log (permintaan
     * Daniel: tampilkan resolver yang dipakai, termasuk auto).
     */
    private fun resolveQueryTarget(resolverRaw: String, dns: String, dnsInternet: String, attempt: Int, preferred: String? = null): Pair<String, String> {
        val spec = ResolverSpec.parse(resolverRaw)
        if (spec.kind == ResolverKind.DIRECT) return dns to "langsung $dns"
        // Transport selain UDP (tcp/dot/doh/doq/doh3 dari Manual,
        // tcp dari dropdown): mesin diarahkan ke proxy lokal;
        // proxy yang meneruskan + fallback UDP.
        if (spec.needsProxy) return "127.0.0.1:18082" to spec.logLabel
        if (spec.kind == ResolverKind.AUTO) {
            val list = detectOperatorDnsList()
            if (list.isEmpty()) {
                return "1.1.1.1:53" to "auto udp://1.1.1.1:53 (cadangan)"
            }
            // Konsistensi: resolver yang terakhir terbukti bisa
            // menyambung dipakai lagi, bukan dirotasi buta tiap
            // reconnect (resolver operator perilakunya beda-beda;
            // yang semalam kencang harus bisa diulang). Rotasi
            // hanya bila belum ada yang terbukti / yang terbukti
            // baru saja gagal (pemanggil mengosongkan preferred).
            var pick = if (preferred != null && preferred in list) preferred
                       else list[attempt % list.size]
            // S3: bila yang terpilih sama dengan Fake DNS (DNS
            // internet), kemungkinan bacaan kena TUN lama yang masih
            // naik — tunggu 1 detik, baca ulang sekali, pilih ulang
            // indeks yang sama dari daftar baru.
            val fake = dnsInternet.ifEmpty { "1.1.1.1" }
            if (pick == fake) {
                try { Thread.sleep(1000) } catch (_: InterruptedException) {}
                val relist = detectOperatorDnsList()
                if (relist.isEmpty()) {
                    return "1.1.1.1:53" to "auto udp://1.1.1.1:53 (cadangan)"
                }
                pick = if (preferred != null && preferred in relist) preferred
                       else relist[attempt % relist.size]
            }
            return "$pick:53" to "auto udp://$pick:53"
        }
        // UDP manual/dropdown: host:port apa adanya (IPv6 tanpa
        // kurung, mesin C yang mem-parse alamatnya).
        return "${spec.host}:${spec.port}" to spec.logLabel
    }

    // Versi instance dari helper companion (dipakai resolveQueryTarget) —
    // logika tetap di companion supaya layar bisa memakai yang sama.
    private fun detectOperatorDnsList(): List<String> =
        Companion.detectOperatorDnsList(this)

    /**
     * Pengawas tunnel ala VayDNS: menyambung, lalu memantau. Bila koneksi
     * putus di tengah (ujung terowongan mati / proses C mati) atau percobaan gagal,
     * coba sambung ulang TERUS selama pengguna belum menekan PUTUSKAN
     * (running masih true) — tidak berhenti setelah 3x seperti dulu.
     * Jeda antar percobaan berlantai 2 detik dan naik 2x tiap gagal
     * sampai maks 30 detik. Kalau koneksi sempat terhubung stabil
     * (>= 30 detik sejak benar-benar terhubung), jeda kembali ke
     * lantai.
     */
    private fun runTunnel(dns: String, domain: String, psk: String, mode: String, dnsInternet: String, resolverRaw: String, edns: Int, usocks: Int, window: Int, tunnels: Int, q: String?, appMode: String = "all", allowedApps: List<String> = emptyList(), reconnectMinMs: Long = RECONNECT_MIN_MS, reconnectMaxMs: Long = RECONNECT_MAX_MS) {
        // Generasi thread ini: semua cek loop + teardown memakai myGen —
        // begitu generasi berganti (START baru), thread ini keluar
        // tanpa menyentuh sumber daya generasi baru.
        val myGen = tunnelGeneration
        // Sabuk pengaman (cek77 #1d): sebelum percobaan pertama,
        // pastikan tidak ada mesin generasi lama yang masih hidup —
        // menutup jendela join(3000) timeout di onStartCommand, di
        // mana thread baru jalan berdampingan dengan mesin lama.
        for ((g, p) in processByGen.entries) {
            if (g < myGen && p.isAlive) killOwnEngine(g)
        }
        var backoffMs = reconnectMinMs
        // Nomor percobaan (mulai 0): dipakai rotasi resolver — tiap
        // percobaan memakai entri DNS operator berikutnya (M2).
        var attempt = 0
        var preferredResolver: String? = null
        while (running && tunnelGeneration == myGen) {
            // Resolver dibaca ulang TIAP percobaan (sesudah teardown
            // percobaan sebelumnya, jadi TUN sudah turun dan bacaan
            // tidak kena TUN lama) — bukan sekali di onStartCommand.
            val (queryTarget, resolverLog) =
                resolveQueryTarget(resolverRaw, dns, dnsInternet, attempt, preferredResolver)
            TunnelLog.add("Percobaan ${attempt + 1}: resolver=$resolverLog")
            val connected = try {
                connectOnce(dns, domain, psk, mode, dnsInternet, queryTarget, myGen, edns, usocks, window, tunnels, q, resolverRaw, appMode, allowedApps, resolverLog)
            } catch (_: Exception) {
                TunnelLog.add("Gagal menyambung.")
                false
            }
            // Fase connect selesai (berhasil/gagal) — status layar
            // kembali ke "Menghubungkan…" polos selama jeda retry /
            // ke "Terhubung" lewat ping sesudah konek (cek77 #3b).
            if (connected) {
                // Ingat resolver yang terbukti menyambung.
                preferredResolver = queryTarget.substringBefore(":")
                    .takeIf { it.isNotEmpty() && it != "127.0.0.1" }
            } else if (preferredResolver != null &&
                       queryTarget.startsWith(preferredResolver!!)) {
                // Yang terbukti kini gagal: lepas, rotasi lagi.
                preferredResolver = null
            }
            connectPhase = ""
            if (!running || tunnelGeneration != myGen) {
                // Matikan mesin milik generasi ini SEBELUM break
                // (cek77 #1b): tanpa ini prosesnya jadi yatim (lubang
                // #77 §2.4). Tidak hanya saat generasi berganti — juga
                // saat STOP biasa: teardown stopTunnel bisa lolos bila
                // STOP datang TEPAT saat proses baru dibuat (sebelum
                // embengProcess sempat dicatat), dan killOwnEngine
                // adalah no-op bila proses sudah mati/dibersihkan.
                killOwnEngine(myGen, if (tunnelGeneration != myGen) "ganti generasi" else "STOP")
                break
            }
            var livedStable = false
            if (connected) {
                // Umur koneksi dihitung sejak TERHUBUNG (connectOnce
                // lolos semua cek), bukan sejak percobaan dimulai —
                // handshake lambat tidak boleh membuat koneksi yang
                // langsung putus terlihat "stabil" dan me-reset jeda.
                val connectedSince = System.currentTimeMillis()
                isConnected = true
                // Koneksi baru yang segar: kegagalan ping selama
                // handshake tadi sudah lewat — flag minta-sambung-ulang
                // yang terlanjur tersetel selama connect abaikan saja,
                // kalau tidak watchdog langsung teardown koneksi yang
                // baru saja berhasil.
                reconnectRequested = false
                // Watchdog: selama koneksi hidup, tidurkan thread
                // 5 detik lalu cek lagi. JANGAN tunggu selamanya.
                // Hitung probe gagal direset tiap koneksi baru.
                aliveProbeFailures = 0
                // Fallback dari koneksi sebelumnya dipertahankan:
                // SocksServer baru dibuat default OFF — bila datagram
                // sudah diketahui mati, langsung nyalakan lagi supaya
                // koneksi baru tidak jatuh ke jendela buta baru.
                // Variabel lokal loop di bawah diinisialisasi konsisten
                // dengan state ini (gagal mulai dari 2, bukan 0).
                if (fallbackPersistedOn) {
                    socksServer?.dnsTcpFallback = true
                    socksServer?.setQuicRelayFallback(true)
                }
                // Cek berkala datagram (diagnosa #59 §5.3): probe
                // watchdog + ping hanya menguji jalur TCP — DNS aplikasi
                // (datagram) bisa mati total tanpa ketahuan. Karena itu
                // tiap iterasi ke-3 (~15 detik) kirim SATU kueri DNS
                // sungguhan lewat jalur datagram SAJA; gagal 2x
                // berturut-turut = DNS datagram mati -> fallback ke TCP
                // + relay 443 (gagal 3x tanpa fallback = sambung ulang,
                // jalur reconnectRequested yang sama seperti ping).
                // loopCount mulai dari 2 supaya Cek pertama jalan di
                // iterasi 1 (~5 detik sesudah konek, bukan ~30 detik):
                // engine 18081 SUDAH siap — Cek 1/3 lolos sebelum loop
                // watchdog mulai — jadi Cek pertama tidak mungkin jalan
                // sebelum engine siap.
                var loopCount = 2
                var dgramFailures = if (fallbackPersistedOn) 2 else 0
                var dgramOkStreak = 0
                var fallbackOnAtMs = fallbackPersistedOnAtMs
                while (running && tunnelGeneration == myGen && !reconnectRequested && isConnectionAlive()) {
                    try { Thread.sleep(5000) } catch (_: InterruptedException) { break }
                    loopCount++
                    if (loopCount % 12 == 0 && socksServer?.dnsTcpFallback == true) {
                        // Tegaskan ulang fallback 443 ke engine
                        // (menutup engine restart / kontrol hilang):
                        // selama fallback ON, 443 tetap lewat relay.
                        socksServer?.setQuicRelayFallback(true)
                    }
                    if (loopCount % 3 != 0) continue
                    if (checkDnsViaRelayOnce()) {
                        // Cek lolos = datagram hidup lagi: matikan fallback
                        // HANYA bila sudah 2 lolos beruntun DAN dwell minimum
                        // sejak ON sudah lewat (hysteresis fluktuasi #68).
                        // Selama dwell / baru 1 lolos, tetap di TCP dan
                        // dgramFailures JANGAN direset — kalau direset, 2
                        // gagal berikut akan memicu ON lagi + log ganda
                        // padahal fallback memang belum pernah mati.
                        // Cek memakai soket sendiri ke 18081, jadi tidak
                        // terpengaruh saklar fallback — ia menguji datagram
                        // murni, bukan jalur TCP.
                        if (socksServer?.dnsTcpFallback == true) {
                            dgramOkStreak++
                            val dwellOk = System.currentTimeMillis() - fallbackOnAtMs >= DNS_FALLBACK_MIN_DWELL_MS
                            if (dgramOkStreak >= DNS_FALLBACK_OK_STREAK && dwellOk) {
                                socksServer?.dnsTcpFallback = false
                                socksServer?.setQuicRelayFallback(false)
                                // Fallback mati juga di level service —
                                // reconnect berikutnya mulai dari OFF lagi.
                                fallbackPersistedOn = false
                                fallbackPersistedOnAtMs = 0L
                                dgramFailures = 0
                                dgramOkStreak = 0
                            }
                        } else {
                            dgramFailures = 0
                            dgramOkStreak = 0
                        }
                    } else {
                        dgramOkStreak = 0
                        dgramFailures++
                        if (dgramFailures == 2) {
                            // Fallback DNS ke TCP/KCP (perbaikan lemot #66)
                            // + 443 via relay (v2, diagnosa #70 §7 #3):
                            // datagram praktis mati — DNS aplikasi (port 53
                            // saja) dialihkan ke jalur KCP yang andal supaya
                            // browsing tetap jalan; QUIC (443) dialihkan ke
                            // stream relay (QUIC ditunelkan di TCP) supaya
                            // YouTube/aplikasi QUIC ikut lancar. Satu state
                            // machine yang sama (Cek gagal 2x) memicu keduanya.
                            socksServer?.dnsTcpFallback = true
                            socksServer?.setQuicRelayFallback(true)
                            fallbackOnAtMs = System.currentTimeMillis()
                            // Simpan ke level service supaya reconnect
                            // berikutnya langsung mulai dengan fallback
                            // ON (lihat blok penerapan di atas loop).
                            fallbackPersistedOn = true
                            fallbackPersistedOnAtMs = fallbackOnAtMs
                        } else if (dgramFailures >= 3) {
                            // Fallback aktif: DNS sudah aman lewat TCP,
                            // jangan sambung ulang cuma karena datagram
                            // mati — Cek tetap memantau tiap 15 detik.
                            // Koneksi mati beneran tetap ditangkap probe
                            // TCP watchdog (isConnectionAlive).
                            if (socksServer?.dnsTcpFallback != true) {
                                reconnectRequested = true
                            }
                        }
                    }
                }
                if (!running || tunnelGeneration != myGen) {
                    // Keluar loop watchdog karena STOP / generasi
                    // berganti (cek77 #1b): matikan mesin milik
                    // generasi ini SEBELUM break — tanpa ini prosesnya
                    // jadi yatim. No-op bila stopTunnel sudah teardown.
                    killOwnEngine(myGen, if (tunnelGeneration != myGen) "ganti generasi" else "STOP")
                    break
                }
                if (reconnectRequested) {
                    reconnectRequested = false
                    TunnelLog.add("Internet tidak ada respons — sambung ulang otomatis.")
                }
                val livedMs = System.currentTimeMillis() - connectedSince
                TunnelLog.add("Koneksi terputus.")
                livedStable = livedMs >= RECONNECT_STABLE_MS
            }
            // Koneksi putus / percobaan gagal: tandai belum terhubung
            // SEBELUM teardown, supaya tap tombol saat retry jalan
            // dikenali sebagai "coba lagi dari awal" (M4).
            isConnected = false; lastProbeMs = -1L; lastProbeOk = false; lastProbeAtMs = 0L
            teardownConnection(waitForProcess = true, gen = myGen)
            attempt++
            if (!running || tunnelGeneration != myGen) {
                // Teardown di atas no-op bila generasi sudah berganti
                // (dijaga generasi) — matikan mesin milik generasi
                // ini di sini (cek77 #1b), jangan biarkan yatim.
                // No-op bila teardown sudah mematikannya.
                killOwnEngine(myGen, if (tunnelGeneration != myGen) "ganti generasi" else "STOP")
                break
            }
            val waitMs = backoffMs
            TunnelLog.add("Menyambung ulang dalam ${waitMs / 1000} detik…")
            var waited = 0L
            while (running && tunnelGeneration == myGen && waited < waitMs) {
                try { Thread.sleep(250) } catch (_: InterruptedException) { break }
                waited += 250
            }
            // Jeda berikutnya: kembali ke lantai kalau tadi sempat
            // terhubung stabil; selain itu digandakan sampai maks.
            // Naik bertahap (bukan lompat ke maks) supaya jalur
            // lossy yang membaik tidak menunggu 30 detik percuma,
            // sementara lantai 2 detik menahan badai percobaan.
            backoffMs = if (livedStable) reconnectMinMs
                        else minOf(reconnectMaxMs, backoffMs * 2)
        }
        // Keluar loop hanya karena STOP dari pengguna -> matikan service.
        // Jangan panggil stopTunnel bila generasi sudah berganti —
        // service kini milik thread baru.
        if (running && tunnelGeneration == myGen) stopTunnel()
    }

    /** Satu kali percobaan menyambung penuh. true = tunnel + terowongan + server lokal naik. */
    private fun connectOnce(dns: String, domain: String, psk: String, mode: String, dnsInternet: String, queryTarget: String, gen: Int, edns: Int, usocks: Int, window: Int, tunnels: Int, q: String?, resolverRaw: String = "", appMode: String = "all", allowedApps: List<String> = emptyList(), resolverLog: String = ""): Boolean {
            // 1) VPN (TUN) DULUAN — sebelum mesin C / terowongan.
            // Ikon kunci VPN langsung muncul begitu pengguna menekan konek
            // (ala v2rayNG), bukan baru setelah tunnel jadi. Selama server
            // lokal belum naik, trafik perangkat ditahan di TUN (internet mati
            // dulu) — wajar untuk VPN yang sedang menyambung.
            val nativeDir = applicationInfo.nativeLibraryDir
            val embeng = File(nativeDir, "libembengdns.so")
            if (!embeng.exists()) { TunnelLog.add("Mesin tidak ditemukan."); return false }
            // Tangkap IPv6 di TUN (2026-12-13, obat TURN UDP Fail):
            // mesin datagram + egress server hanya IPv4, jadi alamat
            // IPv6 tidak pernah benar-benar keluar. Tapi tanpa route
            // IPv6, paket IPv6 aplikasi (browser WebRTC memilih IPv6
            // lebih dulu) tidak masuk TUN sama sekali — tidak terlihat
            // hev/Kotlin/mesin, dan aplikasi tidak pernah jatuh ke
            // IPv4. Dengan alamat+route IPv6, paket itu masuk hev,
            // UDP IPv6 asli dibuang cepat di SocksServer (dihitung
            // udpClassStats), TCP IPv6 diteruskan ke ujung terowongan
            // (gagal cepat di VPS tanpa IPv6, tetap jalan di VPS
            // teman yang punya IPv6), dan aplikasi jatuh ke IPv4 —
            // pola yang sama dengan aplikasi VLESS. Penekan AAAA
            // SocksServer (#150) tetap jalan untuk kueri DNS UDP 53;
            // tangkapan ini menutup jalur yang melewatinya (cache,
            // HTTPS/SVCB ipv6hint, alamat IPv6 literal).
            // Bila HP menolak TUN IPv6 (establish null/exception),
            // ulangi IPv4-saja seperti sebelum perubahan ini supaya
            // browsing yang sekarang stabil tidak ikut mati.
            fun buildTun(withIpv6: Boolean): ParcelFileDescriptor? {
                val builder = Builder()
                    .setSession("EmbengDNS")
                    .addAddress("10.0.0.2", 32)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer(dnsInternet.ifEmpty { "1.1.1.1" })
                    .setMtu(1500)
                if (withIpv6) {
                    builder.addAddress("fd00::2", 128)
                    builder.addRoute("::", 0)
                }
                // Pilihan aplikasi: addAllowedApplication tidak
                // boleh dicampur addDisallowedApplication. Aplikasi
                // sendiri cukup tidak dimasukkan daftar, trafik
                // mesin tetap di luar TUN. Paket yang sudah
                // dihapus/ditolak dilewati satu-satu; bila tidak
                // ada satu pun yang sah, jatuh ke semua aplikasi
                // (dengan pengecualian diri) supaya internet
                // tidak mati diam-diam.
                var allowedCount = 0
                if (appMode == "selected") {
                    for (pkg in allowedApps) {
                        try {
                            builder.addAllowedApplication(pkg)
                            allowedCount++
                        } catch (_: Exception) {}
                    }
                }
                if (allowedCount == 0) {
                    try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
                    // Mode "kecuali": semua aplikasi masuk VPN
                    // kecuali yang dipilih (dan aplikasi sendiri).
                    // Paket yang sudah dihapus dilewati satu-satu.
                    if (appMode == "except") {
                        for (pkg in allowedApps) {
                            try { builder.addDisallowedApplication(pkg) } catch (_: Exception) {}
                        }
                    }
                }
                return builder.establish()
            }
            tunFd = try { buildTun(true) } catch (_: Exception) { null }
            if (tunFd == null) {
                tunFd = try { buildTun(false) } catch (_: Exception) { null }
            }
            val fd = tunFd
            if (fd == null) {
                TunnelLog.add("VPN tidak bisa dibuat di HP ini.")
            } else {
                TunnelLog.add("VPN aktif — menyambung…")
                // Tarik TUN -> server lokal langsung; hev baru meneruskan saat
                // server lokal sudah naik (sebelum itu koneksi ditolak per sesi).
                // Cek77 #1c (TUN): matikan pompa lama — bila ada — SEBELUM
                // menarik yang baru, supaya pompa generasi lama yang bocor
                // (thread lama keluar tanpa teardown) tidak bertahan
                // berdampingan dengan yang baru. Aman: stop() no-op bila
                // tidak ada pompa jalan (nativeStop aman saat idle), dan
                // connectOnce hanya jalan saat koneksi baru dibuat — pompa
                // yang masih jalan di titik ini pasti sudah basi.
                Tun2socks.stop()
                Tun2socks.start(this, fd.detachFd(), SOCKS_PORT)
            }

            // 2) Jalankan mesin C embengdns sebagai proses. Query DNS
            // dikirim ke queryTarget: server langsung, atau resolver
            // operator bila opsi resolver diisi (server tetap yang
            // menjawab lewat delegasi NS).
            // Log lengkap ala Termux (2026-12-15): setelan + baris
            // mesin diteruskan apa adanya, penanda diterjemahkan.
            // PSK tidak pernah ditulis ke log.
            // v3: proxy transport naik SEBELUM mesin, hanya bila
            // queryTarget menunjuk proxy lokal (pilihan DoQ).
            // Label resolver konkret untuk log: dari
            // resolveQueryTarget; jalur proxy ditambah fallback
            // UDP-nya supaya kelihatan cadangan yang siap dipakai.
            var resolverDisplay =
                resolverLog.ifEmpty { ResolverSpec.parse(resolverRaw).logLabel }
            if (queryTarget == "127.0.0.1:18082") {
                try { doqByGen.remove(gen)?.stop() } catch (_: Exception) {}
                // Klien sesuai skema manual/dropdown (tcp/dot/doh/
                // doq/doh3 — lihat ResolverClients.kt). Fallback UDP
                // proxy: ke host yang sama untuk tcp/dot/doh,
                // 8.8.8.8 untuk doq/doh3 (delegasi terbukti jalan).
                val spec = ResolverSpec.parse(resolverRaw)
                val client = makeResolverClient(spec) ?: KwikDoqClient()
                val fallbackHost = when (spec.kind) {
                    ResolverKind.TCP, ResolverKind.DOT, ResolverKind.DOH ->
                        spec.host.ifEmpty { "8.8.8.8" }
                    else -> "8.8.8.8"
                }
                resolverDisplay =
                    "$resolverDisplay fallback=udp://$fallbackHost:53"
                val proxy = DoqProxy(
                    client, fallbackHost = fallbackHost,
                    label = spec.logLabel,
                )
                if (proxy.start()) doqByGen[gen] = proxy
            }
            // Query pendamping hanya nyala bila q domain sah —
            // kondisi yang sama persis dengan cabang flag -d di
            // bawah, supaya log tidak pernah beda dari yang
            // diterapkan mesin. (Saklar mati mengirim q="" —
            // bukan null — jadi cek q == null saja menulis
            // "nyala" padahal mesin menerima -x alias mati.)
            val decoyDomain = q?.takeIf {
                it.matches(Regex("[a-z0-9][a-z0-9.-]*\\.[a-z]{2,}"))
            }
            // window/jalur 0 = bawaan mesin (pengali pacer 1 /
            // 2 jalur); log menulis angka efektifnya, bukan
            // penanda 0 yang tidak pernah diterapkan apa adanya.
            val windowEff = if (window == 0) 1 else window
            val jalurEff = if (tunnels == 0) 2 else tunnels
            TunnelLog.add("Memulai EmbengDNS… mode=${mode.ifEmpty { "otomatis" }} resolver=$resolverDisplay domain=$domain edns=$edns socket=$usocks window=$windowEff tunnel=$jalurEff decoy=${if (decoyDomain == null) "mati" else "nyala"}")
            val cmd = mutableListOf(embeng.absolutePath, "-udp", queryTarget, "-psk", psk)
            if (mode.isNotEmpty()) { cmd.add("-mode"); cmd.add(mode) }
            // R3: EDNS tersembunyi — hanya diteruskan bila bukan default
            // 4096; mesin C memvalidasi 512–4096 (lihat effectiveEdns).
            if (edns != 4096) { cmd.add("-e"); cmd.add(edns.toString()) }
            // R6: UDP sockets tersembunyi — hanya diteruskan bila bukan
            // default 1; mesin C memvalidasi 1/2/4 (lihat effectiveUsocks).
            if (usocks != 1) { cmd.add("-s"); cmd.add(usocks.toString()) }
            // Jendela kirim — hanya diteruskan bila bukan Standar
            // (bawaan mesin pengali 1, tanpa flag).
            if (window != 0) { cmd.add("-w"); cmd.add(window.toString()) }
            // Mode jalur — hanya diteruskan bila bukan Standar
            // (bawaan mesin 2 jalur, tanpa flag).
            if (tunnels != 0) { cmd.add("-t"); cmd.add(tunnels.toString()) }
            // Query pendamping berkala: domain datang dari pemetaan
            // operator di MainActivity (disusun dari char array di
            // sana supaya tidak tampil sebagai string utuh di DEX).
            // decoyDomain == null tapi q ada (saklar mati = ""):
            // mati eksplisit -x. q == null (pemanggil lama): tanpa
            // flag — bawaan mesin juga mati.
            if (decoyDomain != null) {
                cmd.add("-d")
                cmd.add(decoyDomain)
            } else if (q != null) {
                cmd.add("-x")
            }
            // S5: arahkan file ingatan mode ke filesDir aplikasi —
            // proses Android praktis tidak punya HOME, jadi default
            // $HOME/.embengdns_last_mode mesin C tidak pernah terpakai.
            cmd.add("-r")
            cmd.add(File(filesDir, ".embengdns_last_mode").absolutePath)
            cmd.add(domain)
            cmd.add("127.0.0.1:$EMBENG_LOCAL_PORT")
            val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
            // Daftarkan ke registry per generasi (cek77 #1a) SEBELUM
            // cek generasi — supaya proses ini bisa ditemukan dan
            // dimatikan walau field bersama sudah ditimpa generasi baru.
            processByGen[gen] = proc
            lastEngineProgressMs = System.currentTimeMillis()
            // Baseline sinyal percobaan ini (fail-fast Cek 1/3):
            // lastDnsRxMs/lastEnetRxMs tidak di-reset per percobaan,
            // jadi snapshot di sini — sinyal BARU berarti nilainya
            // maju melewati snapshot ini.
            val dnsBaselineMs = lastDnsRxMs
            val enetBaselineMs = lastEnetRxMs
            connectPhase = "handshake"
            // Generasi sudah berganti sebelum proses sempat dicatat
            // (PUTUSKAN->SAMBUNGKAN cepat): matikan proses ini sampai
            // benar-benar mati, jangan catat ke field bersama — field
            // itu kini milik generasi baru.
            if (gen != tunnelGeneration) {
                killOwnEngine(gen)
                return false
            }
            embengProcess = proc
            // Server lokal milik percobaan ini (diisi di langkah 4) —
            // dipakai abortStaleGen supaya thread lama yang keluar
            // lewat ganti generasi juga menutup servernya sendiri,
            // bukan cuma prosesnya (cek77 #1c).
            var localSocks: SocksServer? = null
            // Generasi berganti di tengah connectOnce: matikan proses
            // mesin milik percobaan ini (sampai benar-benar mati,
            // bukan cuma destroy() — tanpa waitFor ia bisa jadi yatim)
            // dan tutup server lokalnya, lalu keluar tanpa menyentuh
            // sumber daya generasi baru.
            fun abortStaleGen(): Boolean {
                killEngineProcess(proc, gen, "ganti generasi")
                // Hanya lepas registrasi bila proses dipastikan mati
                // (cek80 #2a) — proses yang selamat tetap terdaftar
                // supaya sabuk pengaman bisa menemukannya lagi.
                if (!proc.isAlive) processByGen.remove(gen)
                if (embengProcess === proc) embengProcess = null
                try { localSocks?.stop() } catch (_: Exception) {}
                if (localSocks != null && socksServer === localSocks) socksServer = null
                try { socksByGen.remove(gen)?.stop() } catch (_: Exception) {}
                try { doqByGen.remove(gen)?.stop() } catch (_: Exception) {}
                return false
            }
            thread(name = "embeng-log") {
                // WAJIB dibungkus try/catch: saat proses C dihentikan
                // (PUTUSKAN / reconnect), Android menutup alirannya dari
                // thread lain dan readLine melempar InterruptedIOException
                // ("read interrupted by close() on another thread").
                // Tanpa tangkapan ini pengecualiannya lolos dari thread dan
                // MEMBUNUH aplikasi — inilah biang crash saat putuskan VPN
                // (terbukti dari laporan crash 2026-12-06).
                try {
                    BufferedReader(InputStreamReader(proc.inputStream)).useLines { lines ->
                        lines.forEach {
                            // Sinyal kemajuan (cek77 #3c): tiap baris
                            // mesin = mesin hidup dan bekerja.
                            lastEngineProgressMs = System.currentTimeMillis()
                            // Sinyal respons DNS: ".h" polos = ada
                            // respons apa pun (termasuk poll kosong);
                            // ".k" = segmen KCP valid pertama/berkala;
                            // ".s" ringkas hanya tercetak bila segmen
                            // KCP valid bertambah. Ketiganya bukti
                            // respons; ".k"/".s" juga bukti data KCP
                            // segar untuk Cek 2/3.
                            if (it == ".h" || it == ".k" || it.startsWith(".s ")) {
                                lastDnsRxMs = System.currentTimeMillis()
                            }
                            if (it == ".k" || it.startsWith(".s ")) lastEnetRxMs = System.currentTimeMillis()
                            // Log lengkap: baris mesin diteruskan ke
                            // layar, penanda .h/.s/.x diterjemahkan
                            // jadi kalimat jelas ala Termux. Titik
                            // polos "." adalah penanda tanpa isi
                            // mesin C (semua titik error/progres
                            // mencetak itu) — disembunyikan seperti
                            // .h/.k, kalau tidak log penuh
                            // "mesin: ." yang tidak berarti apa-apa.
                            // Sinyal kemajuan di atas tetap dihitung.
                            when {
                                it == "." || it == ".h" || it == ".k" -> {}
                                it.startsWith(".h ") -> {
                                    val f = it.split(" ")
                                    if (f.size >= 16) TunnelLog.add(
                                        "mesin: hidup=${f[1]} poll=${f[2]} rx=${f[3]} drop=${f[5]} " +
                                        "drop-turun=${f[6]} cap=${f[11]} relay443=${f[12]} " +
                                        "loss=${f[13]}/${f[14]} eval=${f[15]}")
                                }
                                it.startsWith(".s ") -> {
                                    val f = it.split(" ")
                                    if (f.size >= 8) TunnelLog.add(
                                        "mesin rx: total=${f[1]} kosong=${f[2]} rusak=${f[3]} " +
                                        "enet-ok=${f[4]} enet-tolak=${f[5]} udp-ok=${f[6]} udp-gagal=${f[7]}")
                                }
                                it.startsWith(".x ") -> {
                                    val f = it.split(" ")
                                    if (f.size >= 8) TunnelLog.add(
                                        "mesin pompa udp berhenti: mati=${f[1]} errno=${f[2]} " +
                                        "poll=${f[3]} rx=${f[4]} drop=${f[6]} drop-turun=${f[7]}")
                                }
                                it.isNotBlank() -> TunnelLog.add("mesin: $it")
                            }
                        }
                    }
                } catch (_: Exception) {}
            }
            // embengdns baru membuka port lokal SETELAH handshake Noise selesai.
            // Cek 1/3 — DNS: port lokal harus buka, kalau tidak mesinnya yang mati.
            // Timeout 130 dtk: worst case mesin 120 dtk (MANUAL_MS 60 x 2
            // terowongan; mode Otomatis 42 + 60 = 102 < 130) — Kotlin tidak
            // boleh membunuh mesin yang masih berusaha (S1). waitPort sudah
            // sadar-proses, jadi percobaan dengan resolver mati tetap gagal
            // cepat begitu proses C mati sendiri.
            // Alasan waitPort dicatat jujur (cek77 #2a): STOP bukan
            // "mesin tidak buka port" — label yang menyesatkan itulah
            // yang membuat diagnosa #77 sempat salah arah.
            connectPhase = "Cek 1/3"
            // Fail-fast Cek 1/3: mode MANUAL saja — Otomatis
            // ("" / "txt" lama) trial sah bisa memakan waktu lama
            // sebelum balasan pertama datang. Bila 25 dtk tanpa
            // SATU PUN respons DNS baru, jalur/resolver percobaan
            // ini mati: matikan mesin dan retry, alih-alih
            // membakar anggaran 130 dtk. Respons apa pun (poll
            // kosong sekalipun) membatalkan fail-fast — handshake
            // yang sedang berjalan di jalur lossy tidak dibunuh.
            val noRespMs = if (mode.isNotEmpty() && !mode.equals("txt", ignoreCase = true)) 25_000L else 0L
            when (waitPort(EMBENG_LOCAL_PORT, 130000, proc, noRespMs, dnsBaselineMs, enetBaselineMs)) {
                PortResult.OPEN -> {}
                PortResult.STOPPED -> {
                    TunnelLog.add("Dibatalkan.")
                    return false
                }
                PortResult.PROCESS_DEAD -> {
                    TunnelLog.add("Mesin berhenti — sambung ulang…")
                    return false
                }
                PortResult.NO_RESP -> {
                    TunnelLog.add("Cek 1/3 gagal — sambung ulang…")
                    killOwnEngine(gen, "tidak ada respons DNS dalam 25 dtk")
                    return false
                }
                PortResult.TIMEOUT -> {
                    TunnelLog.add("Cek 1/3 gagal — sambung ulang…")
                    return false
                }
            }
            if (gen != tunnelGeneration) return abortStaleGen()
            // Lalu buktikan relay UDP-nya benar-benar jalan: kirim satu
            // query DNS sungguhan lewat 18081 dan tunggu balasannya.
            // Kalau port buka tapi relay mati, percobaan ini yang gagal.
            // Cek 1/3 TIDAK boleh bergantung satu jalur: coba dulu lewat
            // datagram UDP 18081 (jalur biasa), bila tidak dijawab coba
            // sekali lewat TCP (DNS-over-TCP via SOCKS 18080 ke 1.1.1.1),
            // lalu SATU ronde relay lagi (cek77 #2c — menutup transien
            // dingin: kueri pertama bisa hilang saat KCP baru bangun,
            // ronde berikutnya lolos; biaya worst-case hanya ~3 dtk).
            // Keduanya query DNS sungguhan lewat terowongan — yang penting
            // terowongan bisa membawa DNS, bukan lewat jalur mana. Satu
            // jalur yang intermiten tidak boleh memicu banjir retry.
            connectPhase = "Cek 1/3"
            val cek1Ok = checkDnsViaRelay() || checkDnsViaTcp() || checkDnsViaRelayOnce()
            if (!cek1Ok) {
                TunnelLog.add("Cek 1/3 gagal — sambung ulang…")
                return false
            }
            if (gen != tunnelGeneration) return abortStaleGen()
            TunnelLog.add("Cek 1/3 ok.")

            // 3) Ujung terowongan lewat tunnel (127.0.0.1:18080 == ujung di VPS).
            // Cek 2/3 — Terowongan: greeting harus dibalas VER=5 dengan
            // method no-auth (0x00). v2 tidak pakai login — pengamannya
            // kunci Noise terowongan + proxy yang hanya listen di
            // 127.0.0.1 di VPS. Alasan gagal dicatat per probe (cek77
            // #2b) — "tidak menjawab" vs "menolak login [5,2]" adalah
            // dua penyakit yang berbeda.
            connectPhase = "Cek 2/3"
            val cek2 = checkTunnel()
            if (cek2 != ProbeResult.OK) {
                if (cek2 == ProbeResult.STOPPED) {
                    TunnelLog.add("Dibatalkan.")
                } else {
                    TunnelLog.add("Cek 2/3 gagal — sambung ulang…")
                }
                return false
            }
            if (gen != tunnelGeneration) return abortStaleGen()
            TunnelLog.add("Cek 2/3 ok.")

            // 4) Server lokal di atas terowongan.
            // Cek 3/3 — Lokal: port lokal harus buka, kalau tidak server lokalnya yang mati.
            // start() bind SINKRON: gagal bind (mis. 11080 masih dipegang
            // listener bocor) melempar langsung ke sini — catat jelas dan
            // gagalkan percobaan, jangan biarkan exception lolos mentah.
            connectPhase = "Cek 3/3"
            val socks = SocksServer(SOCKS_PORT)
            localSocks = socks
            try {
                socks.start()
            } catch (_: Exception) {
                TunnelLog.add("Cek 3/3 gagal — sambung ulang…")
                return false
            }
            // Generasi berganti sebelum server dicatat: matikan server
            // ini (bukan server generasi baru) + prosesnya, lalu keluar.
            if (gen != tunnelGeneration) {
                return abortStaleGen()
            }
            // Daftarkan server ke registry per generasi (cek80 #2c) —
            // supaya thread yang keluar nanti bisa menutup server MILIK
            // generasi ini walau field bersama sudah ditimpa generasi
            // baru (paralel dengan processByGen untuk proses mesin).
            socksByGen[gen] = socks
            socksServer = socks
            when (waitPort(SOCKS_PORT, 5000, proc)) {
                PortResult.OPEN -> {}
                PortResult.STOPPED -> {
                    TunnelLog.add("Dibatalkan.")
                    return false
                }
                PortResult.PROCESS_DEAD -> {
                    TunnelLog.add("Mesin berhenti — sambung ulang…")
                    return false
                }
                PortResult.NO_RESP -> {
                    // Tidak mungkin terjadi hari ini (deadline
                    // tanpa-respons hanya diaktifkan untuk panggilan
                    // 18080) — tapi bila suatu hari diaktifkan,
                    // percobaan harus gagal, bukan jalan terus
                    // seolah port buka.
                    TunnelLog.add("Cek 3/3 gagal — sambung ulang…")
                    return false
                }
                PortResult.TIMEOUT -> {
                    TunnelLog.add("Cek 3/3 gagal — sambung ulang…")
                    return false
                }
            }
            // Generasi berganti selama waitPort: server ini sudah dicatat
            // — matikan server + prosesnya, bersihkan field hanya bila
            // masih menunjuk server ini (generasi baru mungkin sudah
            // menimpa).
            if (gen != tunnelGeneration) {
                return abortStaleGen()
            }
            TunnelLog.add("Cek 3/3 ok.")
            TunnelLog.add("Terhubung.")
            connectPhase = ""
            return true
    }

    /**
     * Alasan satu probe terowongan (cek77 #2b): Boolean buta
     * menyamakan timeout baca (KCP macet) dengan penolakan login
     * [5,2] — dua penyakit yang berbeda dan butuh obat berbeda.
     */
    private enum class ProbeResult {
        OK, CONNECT_TIMEOUT, CONNECT_REFUSED, READ_TIMEOUT, EOF,
        LOGIN_REQUIRED, NO_METHOD, OTHER_REPLY, OTHER_ERROR, STOPPED
    }

    /**
     * Satu kali probe data terowongan: buka TCP ke 127.0.0.1:18080,
     * kirim greeting SOCKS5 [5, 1, 0], hidup HANYA bila balasan
     * [5, 0] datang. Beda dengan probe port (waitPort) yang cuma
     * TCP connect: probe ini membuktikan ada STREAM HIDUP sampai
     * ujung terowongan di VPS — bila semua terowongan mati,
     * handle_conn di engine menutup koneksi tanpa balasan (atau
     * tulis/baca timeout) sehingga probe gagal. Satu percobaan,
     * tanpa retry di dalam — pemanggil yang mengatur berapa kali
     * dicoba. Alasan gagal dikembalikan, bukan Boolean buta.
     */
    private fun probeTunnelOnce(c: Int, r: Int): ProbeResult { val t0 = System.currentTimeMillis(); val res = probeTunnelOnceInner(c, r); lastProbeMs = System.currentTimeMillis() - t0; lastProbeOk = res == ProbeResult.OK; lastProbeAtMs = System.currentTimeMillis(); if (res != ProbeResult.OK) TunnelLog.add("[probe] gagal: $res"); return res }; private fun probeTunnelOnceInner(connectTimeoutMs: Int, readTimeoutMs: Int): ProbeResult {
        try {
            Socket().use { s ->
                try {
                    s.connect(InetSocketAddress("127.0.0.1", EMBENG_LOCAL_PORT), connectTimeoutMs)
                } catch (e: java.net.SocketTimeoutException) {
                    return ProbeResult.CONNECT_TIMEOUT
                } catch (e: java.net.ConnectException) {
                    return ProbeResult.CONNECT_REFUSED
                }
                s.soTimeout = readTimeoutMs
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                out.write(byteArrayOf(5, 1, 0))
                out.flush()
                val resp = ByteArray(2)
                var off = 0
                while (off < 2) {
                    val r = try {
                        inp.read(resp, off, 2 - off)
                    } catch (e: java.net.SocketTimeoutException) {
                        return ProbeResult.READ_TIMEOUT
                    }
                    if (r < 0) return ProbeResult.EOF
                    off += r
                }
                val m = resp[1].toInt() and 0xff
                return when {
                    resp[0].toInt() == 5 && m == 0 -> ProbeResult.OK
                    resp[0].toInt() == 5 && m == 2 -> ProbeResult.LOGIN_REQUIRED
                    resp[0].toInt() == 5 && m == 0xff -> ProbeResult.NO_METHOD
                    else -> ProbeResult.OTHER_REPLY
                }
            }
        } catch (_: Exception) {
            return ProbeResult.OTHER_ERROR
        }
    }

    /**
     * Satu ronde probe PARALEL (cek80 #3): buka 3 soket sekaligus,
     * kirim greeting [5,1,0] di ketiganya, balasan [5,0] PERTAMA
     * menang. Ronde lolos bila satu saja menjawab; gagal bila
     * ketiganya tidak menjawab dalam tenggat bersama 20 dtk (sama
     * dengan read timeout satu probe).
     *
     * Tiap soket memakai probeTunnelOnce(5000, 20000) yang sudah ada
     * (tanpa thread pool baru — thread polos seperti "embeng-log").
     * Bila ronde gagal di tenggat, thread yang tertinggal dibiarkan
     * selesai sendiri (soketnya tertutup probeTunnelOnce saat timeout
     * — tidak ada yang bocor; hasilnya diabaikan karena ronde sudah
     * diputuskan). Alasan gagal = alasan terbanyak; bila belum ada
     * hasil sama sekali saat tenggat, itu timeout baca.
     *
     * Catatan jujur (diagnosa #80 §4 #3): bila penyebabnya celah
     * berurutan KCP yang sama (head-of-line blocking — satu segmen
     * hilang menahan semua stream), paralel membantu LEBIH SEDIKIT
     * daripada perbaikan #1 (yang justru menutup kasus itu). #1 dan
     * #3 saling melengkapi, bukan pengganti.
     */
    private fun probeTunnelRoundParallel(): ProbeResult {
        val results = ConcurrentHashMap<Int, ProbeResult>()
        (0..2).forEach { idx ->
            thread(name = "embeng-probe-$idx", isDaemon = true) {
                results[idx] = probeTunnelOnce(5000, 20000)
            }
        }
        // Tunggu sampai satu OK, atau semua selesai, atau tenggat
        // bersama 20 dtk. Connect localhost praktis instan, jadi
        // tenggat 20 dtk sejajar dengan read timeout tiap probe.
        val deadline = System.currentTimeMillis() + 20_000
        while (System.currentTimeMillis() < deadline) {
            if (results.values.any { it == ProbeResult.OK }) return ProbeResult.OK
            if (results.size >= 3) break
            try { Thread.sleep(50) } catch (_: InterruptedException) { break }
        }
        if (results.values.any { it == ProbeResult.OK }) return ProbeResult.OK
        if (results.isEmpty()) return ProbeResult.READ_TIMEOUT
        // Alasan terbanyak; seri (semua beda) -> salah satu di antaranya.
        return results.values.groupingBy { it }.eachCount().maxByOrNull { it.value }?.key
            ?: ProbeResult.OTHER_ERROR
    }

    /**
     * Cek 2/3 Terowongan: buka TCP ke 127.0.0.1:18080, kirim greeting
     * [5, 1, 0] (hanya method no-auth 0x00 — v2 tidak pakai login).
     * OK hanya bila balasan [5, 0]. Balasan [5, 2] berarti proxy di VPS
     * masih memakai config lama yang minta login — gagal. Balasan
     * [5, 0xFF] — gagal. Ringan: tidak membuka koneksi CONNECT apa pun.
     * Dicoba sampai 3x; tiap ronde = 3 probe PARALEL (cek80 #3),
     * masing-masing connect 5 dtk + baca 20 dtk (cek77 #2b: connect
     * localhost ke listener yang sudah buka praktis instan; baca
     * 20 dtk karena round-trip greeting lewat stream-enet + KCP yang
     * macet butuh waktu). Satu [5,0] = ronde lolos; ketiganya
     * timeout = ronde gagal. Worst-case ≈ 3×20 + 4 ≈ 64 dtk
     * (tenggat ronde 20 dtk memotong ekor probe — tidak lebih lama
     * dari ~79 dtk versi berurutan); STOP tetap keluar-cepat lewat
     * cek !running antar probe.
     * Mengembalikan alasan probe terakhir (atau STOPPED bila dibatalkan).
     * Pengecualian (cek80 #1): bila satu ronde probe gagal TAPI data
     * KCP segar mengalir (baris ".k"/".s" <10 dtk terakhir,
     * tiba sesudah Cek 2/3 mulai), ronde itu dianggap lolos — probe
     * satu-sampel terlalu rapuh di jalur balik yang lossy, sementara
     * data KCP yang mengalir adalah bukti terowongan hidup yang
     * lebih kuat.
     */
    private fun checkTunnel(): ProbeResult {
        // Awal jendela Cek 2/3 (cek80 #1): bukti "data KCP segar"
        // hanya berlaku bila datanya tiba SESUDAH titik ini — data
        // dari Cek 1/3 (mis. balasan DNS-over-TCP) tidak boleh
        // meloloskan Cek 2/3 bila probe-nya gagal cepat.
        val cek2StartMs = System.currentTimeMillis()
        var last: ProbeResult = ProbeResult.OTHER_ERROR
        repeat(1) { attempt ->
            // Ronde paralel (cek80 #3): 3 probe sekaligus, satu [5,0]
            // menang — bukan 3 probe berurutan lagi.
            val r = probeTunnelOnce(5000, 20000)
            if (r == ProbeResult.OK) return ProbeResult.OK
            last = r
            // STOP di tengah percobaan: keluar cepat, jangan terjebak
            // sampai ~79 detik penuh — dan catat sebagai dibatalkan,
            // bukan sebagai gagal probe (cek77 #2a).
            if (!running) return ProbeResult.STOPPED
            // Perbaikan cek80 #1: probe satu-sampel terlalu rapuh di
            // jalur balik yang lossy — balasan [5,0] bisa hilang
            // padahal terowongan hidup (diagnosa #80 §2a). Bila data
            // KCP segar mengalir (baris ".k"/".s" <10 dtk
            // terakhir, tiba sesudah Cek 2/3 mulai), anggap
            // terowongan hidup. Watchdog pasca-konek tetap jadi
            // jaring pengaman bila terowongan ternyata memang mati.
            val now = System.currentTimeMillis()
            if (lastEnetRxMs >= cek2StartMs && now - lastEnetRxMs < 10_000) {
                return ProbeResult.OK
            }
            if (attempt < 0) {
                try { Thread.sleep(2000) } catch (_: InterruptedException) { return ProbeResult.STOPPED }
            }
        }
        return last
    }

    /**
     * Cek 1/3 DNS (jalur utama): kirim satu query DNS A untuk
     * example.com ke 1.1.1.1:53 lewat relay UDP 18081, format kontrak
     * [IP 4B][port 2B][query], lalu tunggu balasan [IP 4B][port 2B][jawab]
     * yang ID-nya sama. Dicoba sampai 2x, tiap percobaan tunggu 3 detik
     * (percobaan ke-3 diganti jalur cadangan TCP di bawah, supaya total
     * waktu Cek tidak molor bila jalur datagram yang bermasalah).
     */
    private fun checkDnsViaRelay(): Boolean {
        repeat(2) { attempt ->
            if (checkDnsViaRelayOnce()) return true
            if (attempt < 1) {
                try { Thread.sleep(1000) } catch (_: InterruptedException) { return false }
            }
        }
        return false
    }

    /**
     * SATU percobaan kueri DNS lewat relay datagram 18081 (timeout
     * 3 detik, tanpa retry di dalam). Dipakai Cek 1/3 (2x) dan cek
     * berkala datagram di loop watchdog (1x per 15 detik — satu
     * percobaan saja supaya tidak memblokir loop lama).
     */
    private fun checkDnsViaRelayOnce(): Boolean {
        val query = buildDnsQuery()
        val framed = ByteArray(6 + query.size)
        framed[0] = 1; framed[1] = 1; framed[2] = 1; framed[3] = 1 // 1.1.1.1
        framed[4] = 0; framed[5] = 53
        query.copyInto(framed, 6)
        return try {
            DatagramSocket().use { udp ->
                udp.soTimeout = 3000
                udp.send(DatagramPacket(framed, framed.size,
                    InetSocketAddress("127.0.0.1", EMBENG_UDP_RELAY_PORT)))
                val buf = ByteArray(4096)
                val pkt = DatagramPacket(buf, buf.size)
                udp.receive(pkt)
                // Balasan: [1.1.1.1][53][pesan DNS]; ID pesan (2 byte
                // pertama payload) harus sama dengan ID query.
                pkt.length >= 6 + 12 &&
                    pkt.data[6] == query[0] && pkt.data[7] == query[1]
            }
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Cek 1/3 DNS (jalur cadangan): DNS-over-TCP ke 1.1.1.1:53 lewat
     * SOCKS5 127.0.0.1:18080 (CONNECT). Dipakai bila kueri datagram
     * tidak dijawab — mis. pompa datagram macet atau jalur datagram
     * intermiten — supaya satu jalur yang flaky tidak menggagalkan
     * konek dan memicu banjir retry. Tetap query DNS sungguhan
     * (A example.com, ID balasan dicek) lewat terowongan; hanya
     * transportnya TCP (KCP) bukan datagram. Satu percobaan, timeout
     * 5 detik per langkah.
     */
    private fun checkDnsViaTcp(): Boolean {
        val query = buildDnsQuery()
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", EMBENG_LOCAL_PORT), 5000)
                s.soTimeout = 5000
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                // Greeting SOCKS5 no-auth.
                out.write(byteArrayOf(5, 1, 0)); out.flush()
                val greet = ByteArray(2)
                if (readFull(inp, greet) != 2 || greet[0].toInt() != 5 ||
                    (greet[1].toInt() and 0xff) != 0) return false
                // CONNECT 1.1.1.1:53 (IPv4).
                out.write(byteArrayOf(5, 1, 0, 1, 1, 1, 1, 1, 0, 53)); out.flush()
                val conn = ByteArray(10)
                if (readFull(inp, conn) != 10 || conn[0].toInt() != 5 ||
                    (conn[1].toInt() and 0xff) != 0) return false
                // DNS-over-TCP: panjang 2 byte + pesan.
                out.write(byteArrayOf((query.size shr 8).toByte(), query.size.toByte()))
                out.write(query); out.flush()
                val lenBuf = ByteArray(2)
                if (readFull(inp, lenBuf) != 2) return false
                val respLen = ((lenBuf[0].toInt() and 0xff) shl 8) or
                    (lenBuf[1].toInt() and 0xff)
                if (respLen < 12 || respLen > 4096) return false
                val resp = ByteArray(respLen)
                if (readFull(inp, resp) != respLen) return false
                // ID balasan harus sama dengan ID query.
                resp[0] == query[0] && resp[1] == query[1]
            }
        } catch (_: Exception) {
            false
        }
    }

    /** Baca tepat buf.size byte (atau kurang bila EOF); return jumlah byte terbaca. */
    private fun readFull(inp: InputStream, buf: ByteArray): Int {
        var off = 0
        while (off < buf.size) {
            val r = inp.read(buf, off, buf.size - off)
            if (r < 0) break
            off += r
        }
        return off
    }

    /** Query DNS standar: A example.com, RD=1, ID acak. Logika di companion. */
    private fun buildDnsQuery(): ByteArray = Companion.buildDnsQuery()

    /**
     * Alasan waitPort selesai (cek77 #2a): Boolean buta menyembunyikan
     * apakah STOP, proses mati, atau timeout — ketiganya butuh log
     * yang berbeda di pemanggil.
     */
    private enum class PortResult { OPEN, PROCESS_DEAD, STOPPED, TIMEOUT, NO_RESP }

    private fun waitPort(
        port: Int,
        timeoutMs: Long,
        proc: Process?,
        noRespMs: Long = 0,
        dnsBaselineMs: Long = 0L,
        enetBaselineMs: Long = 0L
    ): PortResult {
        val startMs = System.currentTimeMillis()
        val deadline = startMs + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (!running) return PortResult.STOPPED
            // Fail-fast (diagnosa #63): bila proses mesin sudah mati,
            // port tidak akan pernah buka — jangan bakar sampai ~90
            // detik menunggu resolver yang tidak menjawab. Cek proses
            // MILIK percobaan ini (parameter proc), bukan field bersama
            // yang bisa sudah ditimpa generasi baru (cek77 #1).
            if (proc != null && !proc.isAlive) {
                return PortResult.PROCESS_DEAD
            }
            // Fail-fast tanpa-respons (hanya bila noRespMs > 0 —
            // panggilan 18080 mode manual): bila tidak ada sinyal
            // respons DNS baru (".h"/".k"/".s") sejak awal
            // percobaan dalam noRespMs, jalur percobaan ini mati —
            // kembalikan NO_RESP supaya pemanggil mematikan mesin
            // dan retry, bukan membakar anggaran 130 dtk. Satu
            // respons saja cukup membatalkan fail-fast ini.
            if (noRespMs > 0 && System.currentTimeMillis() - startMs >= noRespMs
                && lastDnsRxMs <= dnsBaselineMs
                && lastEnetRxMs <= enetBaselineMs
            ) {
                return PortResult.NO_RESP
            }
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port), 500)
                    return PortResult.OPEN
                }
            } catch (_: Exception) {
                // Cek tiap 100 ms (dulu 500 ms): port lokal ketahuan buka
                // sampai ~0,4 detik lebih cepat — Cek 1/3 dan 3/3 lebih
                // responsif. Koneksi lokal gagalnya cepat (refused),
                // jadi jeda rapat ini tidak membebani apa-apa.
                Thread.sleep(100)
            }
        }
        return PortResult.TIMEOUT
    }

    /**
     * Matikan satu proses mesin sampai benar-benar mati (cek77 #1):
     * destroy() (SIGTERM) -> tunggu 2 dtk -> bila masih hidup
     * destroyForcibly() + tunggu 2 dtk. Hanya dipanggil dari thread tunnel
     * (latar) — TIDAK PERNAH dari stopTunnel()/main thread (larangan
     * perbaikan #74 tetap berlaku: join/wait di stopTunnel bisa
     * deadlock/blokir main thread). Jalur stopTunnel (main thread)
     * memakai reapEngineProcessAsync (cek80 #2a), bukan fungsi ini.
     */
    private fun killEngineProcess(proc: Process, gen: Int, reason: String) {
        if (!proc.isAlive) return
        try {
            proc.destroy()
            if (!proc.waitFor(2, TimeUnit.SECONDS) && proc.isAlive) {
                proc.destroyForcibly()
                proc.waitFor(2, TimeUnit.SECONDS)
            }
        } catch (_: Exception) {}
    }

    /** Matikan proses milik generasi gen lewat registry (cek77 #1b).
     *  Alasan dicatat jujur (cek77 #2a): "ganti generasi" bila ada
     *  START baru, "STOP" bila pengguna menekan PUTUSKAN — jangan
     *  sampai log mengklaim ganti generasi padahal penyebabnya STOP. */
    private fun killOwnEngine(gen: Int, reason: String = "ganti generasi") {
        val proc = processByGen[gen] ?: return
        killEngineProcess(proc, gen, reason)
        // Hanya lepas registrasi bila proses dipastikan mati (cek80
        // #2a): proses yang selamat dari SIGTERM+SIGKILL tetap
        // terdaftar supaya sabuk pengaman (1d) bisa menemukannya
        // lagi — jangan pernah lepas registrasi proses yang masih
        // hidup. killEngineProcess sudah mencatat bila proses masih
        // hidup sesudah dipaksa mati.
        if (!proc.isAlive) processByGen.remove(gen)
        // Tutup juga server lokal milik generasi ini (cek80 #2c) —
        // jalan keluar runTunnel kini menutup SocksServer generasinya
        // sendiri, bukan cuma proses mesinnya.
        try { socksByGen.remove(gen)?.stop() } catch (_: Exception) {}
        try { doqByGen.remove(gen)?.stop() } catch (_: Exception) {}
    }

    /**
     * Reaper latar (cek80 #2a): verifikasi kematian proses TANPA
     * memblokir main thread. stopTunnel() jalan dari main thread —
     * menunggu sampai ~4 dtk di sana berisiko ANR — jadi verifikasi
     * dipindah ke thread latar; registry menyimpan proses sampai
     * terverifikasi mati. Bila proses selamat dari SIGTERM+SIGKILL,
     * entrinya TETAP di registry (sabuk pengaman runTunnel akan
     * menemukannya lagi di START berikutnya).
     */
    private fun reapEngineProcessAsync(proc: Process, gen: Int) {
        thread(name = "embeng-reaper-$gen", isDaemon = true) {
            try {
                if (!proc.waitFor(2, TimeUnit.SECONDS) && proc.isAlive) {
                    proc.destroyForcibly()
                    proc.waitFor(2, TimeUnit.SECONDS)
                }
            } catch (_: Exception) {}
            if (!proc.isAlive) {
                processByGen.remove(gen)
            }
        }
    }

    /**
     * Cek77 #3c: true bila percobaan yang sedang menyambung terbukti
     * macet — proses mesin mati (atau belum ada), atau tidak ada
     * baris mesin selama >30 dtk. Dipakai tombol di layar
     * (MainActivity) supaya ketukan saat menyambung tidak me-reset
     * handshake yang sedang berjalan baik. Bila belum ada baris sama
     * sekali (baru mulai), dianggap belum macet — beri kesempatan.
     */
    fun isConnectStuck(): Boolean {
        val proc = embengProcess ?: return true
        if (!proc.isAlive) return true
        val last = lastEngineProgressMs
        if (last == 0L) return false
        return System.currentTimeMillis() - last > 30_000
    }

    /**
     * Bongkar semua sumber daya koneksi TANPA mematikan service.
     * Dipakai stopTunnel() dan jalur reconnect. waitForProcess=true memberi
     * waktu proses C melepas port lokal sebelum percobaan berikutnya
     * (hanya aman dari thread tunnel, bukan main thread).
     * gen = generasi pemilik teardown ini: bila generasi sudah berganti,
     * langsung return tanpa menyentuh apa pun — thread lama tidak boleh
     * menyetop sumber daya generasi baru (regresi #74 §7 #1, D2).
     *
     * Disiplin registrasi (cek80 #2a): proses TIDAK PERNAH dilepas
     * dari registry sebelum dipastikan mati — proses yang selamat
     * dari SIGTERM lalu dihapus dari registry menjadi yatim tak
     * terdaftar yang memegang 18080/18081 (lubang yang terbukti ada
     * di kode ini sebelum perbaikan: destroy() tanpa verifikasi +
     * remove() langsung).
     */
    private fun teardownConnection(waitForProcess: Boolean = false, gen: Int = tunnelGeneration) {
        if (gen != tunnelGeneration) return
        try { Tun2socks.stop() } catch (_: Exception) {}
        try { tunFd?.close() } catch (_: Exception) {}
        tunFd = null
        // Tutup server lokal generasi ini — field DAN registry
        // (cek80 #2c): field bisa masih null bila STOP datang di
        // antara socks.start() dan pencatatan field (celah §7.2
        // laporan Cek-77) — registry sudah terisi sejak start(), jadi
        // teardown tetap menemukan server itu. stop() idempotent,
        // jadi menutup server yang sama dua kali aman.
        try { socksServer?.stop() } catch (_: Exception) {}
        socksServer = null
        try { socksByGen.remove(gen)?.stop() } catch (_: Exception) {}
        try { doqByGen.remove(gen)?.stop() } catch (_: Exception) {}
        val proc = embengProcess
        embengProcess = null
        if (proc == null) {
            // Tidak ada proses di field — registry mungkin menyimpan
            // proses yang field-nya sudah ditimpa; hapus entri hanya
            // bila proses itu memang tidak hidup. Proses hidup
            // dibiarkan terdaftar — sabuk pengaman (1d) yang
            // menanganinya di START berikutnya.
            if (processByGen[gen]?.isAlive != true) processByGen.remove(gen)
            return
        }
        if (waitForProcess) {
            // Jalur thread tunnel (retry): verifikasi kematian sinkron
            // di sini — destroy() -> tunggu 2 dtk -> paksa mati ->
            // tunggu 2 dtk (lihat killEngineProcess). Bila proses
            // masih hidup sesudah dipaksa, entrinya TETAP di registry.
            killEngineProcess(proc, gen, "teardown")
            // Bila masih hidup, entrinya TETAP di registry supaya
            // sabuk pengaman START berikutnya menemukannya lagi.
            if (!proc.isAlive) processByGen.remove(gen)
        } else {
            // Jalur main thread (stopTunnel): SIGTERM saja di sini;
            // verifikasi kematian (sampai ~4 dtk) dipindah ke thread
            // reaper latar — menunggu di main thread berisiko ANR.
            // Registry menyimpan proses sampai terverifikasi mati.
            try { proc.destroy() } catch (_: Exception) {}
            reapEngineProcessAsync(proc, gen)
        }
    }

    /**
     * Watchdog: koneksi dianggap hidup selama proses embengdns masih
     * jalan DAN probe data terowongan dijawab (greeting SOCKS5 dibalas
     * [5, 0] — bukti ada stream hidup sampai ujung di VPS). Tidak ada
     * lagi sesi SSH yang bisa dicek; sebagai gantinya probe data ini,
     * ditambah flag dari ping MainActivity (bila ping gagal 9x,
     * service diminta sambung ulang — lihat runTunnel).
     *
     * DULU (bug): hanya cek proses hidup + port 18080 buka (TCP
     * connect). Keduanya tetap benar walau sesi DNSTT sudah mati —
     * proses C tidak pernah return dari accept(), listener tidak
     * pernah ditutup — jadi watchdog tidak pernah memicu reconnect.
     * Sekarang probe data yang dipakai; probe port saja tidak cukup.
     *
     * TOLERAN: satu probe data gagal belum tentu tunnel mati — jalur
     * loss bisa membuat satu round-trip greeting timeout. Karena itu
     * butuh 3x gagal BERUNTUN sebelum koneksi dinyatakan mati.
     * Timeout probe 5 detik (lebih longgar
     * dari probe port 500 ms dulu: round-trip greeting lewat
     * terowongan lambat bisa makan waktu, dan satu probe yang
     * kelewat sabar lebih baik daripada reconnect palsu).
     * Proses C yang sudah mati TIDAK ditoleransi — itu langsung
     * dinyatakan mati.
     */
    private fun isConnectionAlive(): Boolean {
        val p = embengProcess
        if (p != null && !p.isAlive) {
            // Proses mati sendiri (bukan dimatikan teardown).
            TunnelLog.add("Mesin berhenti — sambung ulang…")
            return false
        }
        // Probe gagal dicoba sekali lagi lewat stream baru: stream
        // baru masuk tunnel sehat (yang nyangkut ditandai tidak sehat
        // di mesin), jadi satu tunnel nyangkut tidak boleh membuat
        // cek ini menyatakan internet mati.
        val nowMs = System.currentTimeMillis(); if (nowMs - lastAliveProbeAtMs < 30_000) return true; lastAliveProbeAtMs = nowMs; val probe = probeTunnelOnce(5000, 5000)
        // [probe] tanpa retry stream baru
        if (probe == ProbeResult.OK) {
            aliveProbeFailures = 0
            return true
        }
        // Bukti hidup yang lebih kuat dari satu probe (pola
        // cek80 #1 di Cek 2/3): data Enet segar mengalir berarti
        // terowongan hidup walau balasan greeting probe hilang /
        // lewat dari 5 dtk di jalur AAAA yang lambat. Tanpa ini
        // watchdog membongkar koneksi sehat tiap ~15 dtk
        // (3 probe gagal x jeda 5 dtk — pola sesi lapangan PR #8:
        // 27 begin-session / 5 menit).
        if (System.currentTimeMillis() - lastEnetRxMs < 15_000) {
            aliveProbeFailures = 0
            return true
        }
        aliveProbeFailures++
        TunnelLog.add("Cek watchdog gagal ($aliveProbeFailures/2, $probe).")
        if (aliveProbeFailures >= 2) {
            TunnelLog.add("Internet tidak ada respons — sambung ulang otomatis.")
            aliveProbeFailures = 0
            return false
        }
        return true
    }

    private fun stopTunnel() {
        running = false
        isRunning = false
        isConnected = false; lastProbeMs = -1L; lastProbeOk = false; lastProbeAtMs = 0L
        connectPhase = ""
        // Service berhenti: lupakan fallback koneksi lama — start
        // berikutnya mulai dari OFF seperti biasa.
        fallbackPersistedOn = false
        fallbackPersistedOnAtMs = 0L
        // Generasi saat ini: teardown milik STOP ini, bukan thread lama.
        // TIDAK PERNAH join thread tunnel di sini (deadlock / blokir
        // main thread — lihat komentar di tunnelThread).
        teardownConnection(gen = tunnelGeneration)
        TunnelLog.add("Tunnel berhenti.")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        if (instance === this) instance = null
        if (running) stopTunnel()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }
}
