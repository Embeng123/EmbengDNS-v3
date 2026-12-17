package com.embengdns.v3

import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

/**
 * Server lokal minimal (v2 — TANPA SSH/JSch).
 *
 * TCP (CONNECT): tiap koneksi dibuka sebagai soket TCP biasa ke
 * 127.0.0.1:18080 (ujung terowongan mesin C), greeting SOCKS5 tanpa
 * login (method 0x00 saja — v2 TIDAK pakai username/password: proxy
 * di VPS hanya listen di 127.0.0.1, jadi satu-satunya jalan masuk
 * adalah lewat terowongan yang butuh kunci Noise; login jadi
 * redundan), lalu request CONNECT diteruskan apa adanya ke ujung
 * terowongan di VPS. Ujung terowongan yang konek ke internet. Nama
 * domain diteruskan apa adanya (ATYP 3) supaya ujung yang me-resolve.
 *
 * UDP (ASSOCIATE): SEMUA datagram UDP (termasuk DNS port 53) diteruskan
 * ke relay UDP mesin C di 127.0.0.1:18081, format kontrak:
 *   aplikasi -> engine: [IP tujuan IPv4 4 byte BE][port tujuan 2 byte BE][payload]
 *   engine -> aplikasi: [IP sumber IPv4 4 byte BE][port sumber 2 byte BE][payload]
 * Tiap ASSOCIATE punya DatagramSocket sendiri (pola v1): balasan
 * engine kembali ke soket asosiasi itu dan diteruskan ke pengirim
 * datagramnya langsung — tidak ada peta bersama, jadi dua kueri DNS
 * yang tumpang tindih tidak bisa salah alamat (bug peta v2, diagnosa
 * #59 §6.2: satu soket + peta berkunci tujuan menimpa pemilik balasan).
 */
class SocksServer(private val port: Int) {
    companion object {
        /** Ujung TCP terowongan + relay UDP mesin C. */
        const val TUNNEL_TCP_PORT = 18080
        const val TUNNEL_UDP_RELAY_PORT = 18081
    }

    @Volatile private var stopped = false
    // Counter UDP (diagnosa #63): berapa datagram aplikasi diteruskan
    // ke mesin 18081, berapa balasan dikirim balik ke HP, berapa
    // dibuang karena gagal parse — membedakan "hev tidak mengantar"
    // dari "pompa tidak membaca". Dibaca berkala dari watchdog
    // (EmbengVpnService) lewat udpStats(); angka kumulatif sejak
    // SocksServer dibuat.
    private val udpForwarded = AtomicLong(0)
    private val udpReplies = AtomicLong(0)
    private val udpDropped = AtomicLong(0)
    // Peredam log beruntun (2026-12-17): kegagalan stream yang sama
    // dan penolakan CONNECT IPv6 (rep=4, VPS tanpa rute IPv6) bisa
    // membanjiri log. Keduanya diringkas maks 1 baris/10 dtk dengan
    // hitungan yang diringkas; penolakan IPv6 tetap gagal cepat
    // (tidak di-retry) supaya aplikasi jatuh ke IPv4.
    private val logLock = Any()
    private var lastStreamFailLogMs = 0L
    private var suppressedStreamFail = 0
    private var lastIpv6RepLogMs = 0L
    private var suppressedIpv6Rep = 0
    private fun logStreamFail(msg: String) {
        synchronized(logLock) {
            val now = System.currentTimeMillis()
            if (now - lastStreamFailLogMs >= 10_000) {
                val s = suppressedStreamFail
                suppressedStreamFail = 0
                lastStreamFailLogMs = now
                TunnelLog.add(if (s > 0) "$msg (+$s kegagalan serupa diringkas)" else msg)
            } else suppressedStreamFail++
        }
    }
    private fun logIpv6Rep(rep: Int) {
        synchronized(logLock) {
            val now = System.currentTimeMillis()
            if (now - lastIpv6RepLogMs >= 10_000) {
                val s = suppressedIpv6Rep
                suppressedIpv6Rep = 0
                lastIpv6RepLogMs = now
                TunnelLog.add("SOCKS CONNECT IPv6 ditolak ujung terowongan rep=$rep (tanpa rute IPv6; aplikasi jatuh ke IPv4)" +
                    if (s > 0) " (+$s serupa diringkas)" else "")
            } else suppressedIpv6Rep++
        }
    }

    /** (diteruskan ke mesin, balasan ke HP, dibuang gagal parse). */
    fun udpStats(): Triple<Long, Long, Long> =
        Triple(udpForwarded.get(), udpReplies.get(), udpDropped.get())
    // Counter kelas port (diagnosa internal saja, TIDAK tampil di
    // UI/log): datagram kelas suara diteruskan ke mesin, kueri
    // AAAA dijawab kosong lokal, datagram IPv6 asli dibuang.
    // Membedakan "paket suara tidak sampai sini" dari "sampai tapi
    // dibuang" tanpa membuka apa pun ke pengguna.
    private val udpVoiceForwarded = AtomicLong(0)
    private val dnsAaaaSuppressed = AtomicLong(0)
    private val udpIpv6Dropped = AtomicLong(0)

    /** (kelas suara diteruskan, AAAA dijawab kosong, IPv6 asli dibuang). */
    fun udpClassStats(): Triple<Long, Long, Long> =
        Triple(udpVoiceForwarded.get(), dnsAaaaSuppressed.get(), udpIpv6Dropped.get())
    // Counter asosiasi (diagnosa internal, TIDAK tampil UI/log):
    // asosiasi dibuka, datagram klien diterima sebelum parse,
    // datagram kelas suara terlihat sesudah parse. Membedakan
    // "hev tidak membuka asosiasi", "asosiasi ada tapi datagram
    // tidak dikirim hev", dan "datagram sampai sini tapi gagal
    // parse/diteruskan". Menyambungkannya ke log server butuh
    // perubahan format counter mesin C + server (terpisah).
    private val udpAssocOpened = AtomicLong(0)
    private val udpClientDatagrams = AtomicLong(0)
    private val udpVoiceSeen = AtomicLong(0)

    /** (asosiasi dibuka, datagram klien diterima, kelas suara terlihat). */
    fun udpAssocStats(): Triple<Long, Long, Long> =
        Triple(udpAssocOpened.get(), udpClientDatagrams.get(), udpVoiceSeen.get())
    // Fallback DNS ke TCP/KCP (perbaikan lemot #66, 2026-12-11):
    // bila true, datagram DNS port 53 TIDAK lagi ke mesin 18081
    // (jalur datagram) melainkan dijawab lewat DNS-over-TCP melalui
    // SOCKS5 127.0.0.1:18080 (jalur KCP yang andal). Hanya port 53 —
    // QUIC (443) dan UDP lain tetap ke 18081 seperti biasa. Saklar ini
    // ditulis watchdog EmbengVpnService (gagal Cek datagram 2x -> ON,
    // Cek lolos -> OFF); Cek memakai soket sendiri ke 18081, jadi ia
    // tetap menguji datagram murni walau fallback aktif.
    // SocksServer dibuat baru tiap konek, jadi default OFF tiap konek.
    @Volatile var dnsTcpFallback = false
    // Counter DNS-over-TCP (diagnosa): berapa kueri DNS dijawab lewat
    // TCP dan berapa yang berhasil — dibaca watchdog tiap ~60 detik
    // saat fallback aktif, supaya terlihat apakah perbaikan datang
    // dari datagram atau dari TCP.
    private val dnsTcpTried = AtomicLong(0)
    private val dnsTcpOk = AtomicLong(0)

    /** (kueri DNS via TCP, berhasil). */
    fun dnsTcpStats(): Pair<Long, Long> =
        Pair(dnsTcpTried.get(), dnsTcpOk.get())

    /**
     * Fallback QUIC/443 via relay (v2, 2026-12-11, diagnosa #70 §7 #3):
     * kirim SATU datagram kontrol ke engine 127.0.0.1:18081 — frame
     * sama seperti datagram aplikasi, tapi IP tujuan 0.0.0.0 + port 0
     * + payload HARUS persis "q7f3a91c04bd82e6" (16 byte) atau
     * "q7f3a91c04bd82e60" (17 byte). Engine menyetel/membersihkan flag
     * sesi dgram_relay_443: ON = datagram UDP port 443 dialihkan dari
     * jalur datagram ke stream relay (QUIC ditunelkan di TCP); OFF =
     * 443 kembali ke datagram. Gagal kirim -> diam: watchdog
     * menegaskan ulang berkala bila fallback ON. Dipanggil HANYA dari
     * watchdog EmbengVpnService, mengikuti status fallback DNS yang
     * sama (satu state machine, bukan pemicu sendiri).
     */
    fun setQuicRelayFallback(on: Boolean) {
        val magic = if (on) "q7f3a91c04bd82e6" else "q7f3a91c04bd82e60"
        val magicBytes = magic.toByteArray(Charsets.US_ASCII)
        // ByteArray baru = 0 semua: 6 byte pertama = IP 0.0.0.0 + port 0.
        val frame = ByteArray(6 + magicBytes.size)
        magicBytes.copyInto(frame, 6)
        try {
            DatagramSocket().use { s ->
                s.send(DatagramPacket(frame, frame.size,
                    InetSocketAddress("127.0.0.1", TUNNEL_UDP_RELAY_PORT)))
            }
        } catch (_: Exception) { }
    }
    @Volatile private var serverSocket: ServerSocket? = null

    // Resolve nama domain TIDAK boleh di thread loop relay (InetAddress
    // bisa menunggu DNS yang jawabannya justru lewat loop ini -> macet).
    // Pakai pool terpisah; di praktik hev selalu kirim IPv4, jadi jalur
    // ini hampir tidak pernah dipakai.
    private val dnsResolvePool = Executors.newCachedThreadPool()

    /**
     * Bind SINKRON di thread pemanggil (regresi #74 §7 #1, D1): gagal
     * bind -> exception langsung ke pemanggil (connectOnce mencatatnya),
     * bukan log dari thread latar. Soket hasil bind disimpan ke field
     * SEBELUM thread accept jalan, jadi stop() yang datang kapan pun
     * selalu menutup soket yang sama — tidak ada lagi jendela bocor
     * stop-sebelum-field-terisi. Loop accept menutup soket di finally,
     * jadi tidak ada jalan keluar tanpa close.
     */
    fun start() {
        val ss = ServerSocket()
        try {
            ss.reuseAddress = true
            ss.bind(InetSocketAddress("127.0.0.1", port))
        } catch (e: Exception) {
            try { ss.close() } catch (_: Exception) {}
            throw e
        }
        serverSocket = ss
        thread(name = "local-accept") {
            try {
                while (!stopped) {
                    val client = ss.accept()
                    thread(name = "local-conn") { handle(client) }
                }
            } catch (_: Exception) {
            } finally {
                try { ss.close() } catch (_: Exception) {}
            }
        }
    }

    fun stop() {
        stopped = true
        try { serverSocket?.close() } catch (_: Exception) {}
        try { dnsResolvePool.shutdownNow() } catch (_: Exception) {}
    }

    private fun handle(client: Socket) {
        var upstream: Socket? = null
        try {
            val input = client.getInputStream()
            val output = client.getOutputStream()
            // greeting: VER NMETHODS METHODS...
            val head = readN(input, 2)
            if (head[0].toInt() != 5) { client.close(); return }
            readN(input, head[1].toInt() and 0xff)
            output.write(byteArrayOf(5, 0)) // no auth
            output.flush()
            // request: VER CMD RSV ATYP ...
            val req = readN(input, 4)
            if (req[0].toInt() != 5) { client.close(); return }
            if (req[1].toInt() == 3) { // UDP ASSOCIATE
                handleUdpAssociate(client, input, output, req[3].toInt())
                return
            }
            if (req[1].toInt() != 1) { // selain CONNECT ditolak
                output.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0)); output.flush()
                client.close(); return
            }
            // Alamat tujuan diteruskan apa adanya ke ujung
            // terowongan (IPv4 / nama domain / IPv6 asli — ujung
            // yang me-resolve / konek). IPv6 bentuk IPv4-mapped
            // (::ffff:a.b.c.d) diturunkan jadi IPv4 biasa: itu
            // memang alamat IPv4 yang dibungkus IPv6.
            val addrBytes: ByteArray = when (req[3].toInt()) {
                1 -> byteArrayOf(1) + readN(input, 4)
                3 -> {
                    val len = readN(input, 1)[0].toInt() and 0xff
                    byteArrayOf(3, len.toByte()) + readN(input, len)
                }
                4 -> {
                    val a = readN(input, 16)
                    val mapped = isIpv4Mapped(a)
                    if (mapped != null) byteArrayOf(1) + mapped
                    else byteArrayOf(4) + a
                }
                else -> { client.close(); return }
            }
            val pb = readN(input, 2)
            val destPort = ((pb[0].toInt() and 0xff) shl 8) or (pb[1].toInt() and 0xff); if (addrBytes[0].toInt() == 4) { logIpv6Rep(4); output.write(byteArrayOf(5, 4, 0, 1, 0, 0, 0, 0, 0, 0)); output.flush(); client.close(); return }

            // TCP ke ujung terowongan, lalu greeting SOCKS5 tanpa login
            // (method 0x00). v2 tidak pakai username/password.
            // Retry SEKALI bila greeting/stream gagal sebelum REP
            // diterima: stream bisa ditolak server (slot kanal lama
            // masih dipegang thread aplikasi, penjaga ABA) dan
            // penolakan itu asinkron — tanpa retry koneksi aplikasi
            // langsung mati REP 5 padahal percobaan berikutnya di
            // kanal lain sehat (lapangan 2026-12-16: HTTPS timeout
            // lalu HTTP langsung connection refused). REP bukan 0
            // dari VPS adalah kegagalan dial NYATA: tidak di-retry,
            // dan REP aslinya diteruskan ke aplikasi (dulu semua
            // kegagalan diratakan jadi REP 5 tanpa log, jadi
            // "connection refused" tidak membuktikan apa-apa).
            var up: Socket? = null
            var failRep = 5
            var attempt = 0
            while (up == null && attempt < 2) {
                attempt++
                val cand = Socket()
                var repReceived: Int? = null
                try {
                    cand.connect(InetSocketAddress("127.0.0.1", TUNNEL_TCP_PORT), 15000)
                    cand.soTimeout = 10000 // timeout greeting saja; CONNECT diatur terpisah di bawah
                    val upIn = cand.getInputStream()
                    val upOut = cand.getOutputStream()
                    greetUpstreamNoAuth(upIn, upOut); cand.soTimeout = 20000 // timeout CONNECT terpisah dari greeting; retry selalu stream baru
                    // CONNECT ke ujung terowongan: alamat diteruskan
                    // apa adanya (lihat addrBytes di atas).
                    upOut.write(byteArrayOf(5, 1, 0) + addrBytes +
                        byteArrayOf(((destPort shr 8) and 0xff).toByte(), (destPort and 0xff).toByte()))
                    upOut.flush()
                    val repHead = readN(upIn, 4)
                    if (repHead[0].toInt() != 5 || repHead[1].toInt() != 0) {
                        repReceived = repHead[1].toInt() and 0xff
                        throw IllegalStateException("ujung terowongan gagal CONNECT ($repReceived)")
                    }
                    // Lewati sisa alamat balasan (panjangnya tergantung ATYP).
                    when (repHead[3].toInt()) {
                        1 -> readN(upIn, 4)
                        3 -> readN(upIn, (readN(upIn, 1)[0].toInt() and 0xff))
                        4 -> readN(upIn, 16)
                        else -> throw IllegalStateException("ATYP balasan tidak dikenal")
                    }
                    readN(upIn, 2) // port balasan, diabaikan
                    // Fail-fast pompa (2026-12-12): timeout baca 120 dtk
                    // supaya stream macet tidak gantung selamanya;
                    // cukup longgar untuk stall by.U berdurasi menitan.
                    cand.soTimeout = 120_000
                    up = cand
                    upstream = cand
                } catch (e: Exception) {
                    try { cand.close() } catch (_: Exception) {}
                    if (repReceived != null) {
                        failRep = repReceived
                        if (addrBytes[0].toInt() == 4) logIpv6Rep(repReceived)
                        else TunnelLog.add("SOCKS CONNECT ditolak ujung terowongan rep=$repReceived")
                        break
                    }
                    logStreamFail("[pengguna] SOCKS stream gagal (percobaan $attempt): ${e.javaClass.simpleName} ${e.message ?: ""}")
                    if (attempt >= 2) failRep = 5
                }
            }
            if (up == null) {
                try {
                    output.write(byteArrayOf(5, failRep.toByte(), 0, 1, 0, 0, 0, 0, 0, 0)); output.flush()
                } catch (_: Exception) {}
                client.close(); return
            }

            output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            output.flush()

            val upIn: InputStream = up!!.getInputStream()
            val upOut: OutputStream = up.getOutputStream()
            // Half-close, bukan close penuh: EOF satu arah hanya
            // shutdownOutput lawan. close() dengan data belum terbaca
            // di kernel = RST ke tun2socks (ERR_CONNECTION_RESET)
            // dan memotong payload arah sebaliknya yang masih jalan.
            val t = thread(name = "local-up") {
                pump(input, upOut) { try { up!!.shutdownOutput() } catch (_: Exception) {} }
            }
            pump(upIn, output) { try { client.shutdownOutput() } catch (_: Exception) {} }
            t.join(2000)
        } catch (e: Exception) {
            // Koneksi gagal/diputus di tengah: soket ditutup di finally.
        } finally {
            try { upstream?.close() } catch (_: Exception) {}
            try { client.close() } catch (_: Exception) {}
        }
    }

    /**
     * Greeting SOCKS5 ke ujung terowongan TANPA login (method 0x00 saja).
     * v2 tidak pakai username/password (dihapus 2026-12-09 atas keputusan
     * Paulina): proxy di VPS hanya listen di 127.0.0.1, jadi satu-satunya
     * jalan masuk adalah lewat terowongan DNSTT yang butuh kunci Noise —
     * login user/pass jadi redundan. Balasan yang diterima hanya 0x00;
     * balasan 0x02 berarti proxy di VPS masih memakai config lama yang
     * minta login — gagal dengan pesan yang jelas. Balasan 0xFF → gagal.
     * Gagal di sini TIDAK di-retry di level ini (biarkan alur reconnect
     * service yang menangani).
     */
    private fun greetUpstreamNoAuth(upIn: InputStream, upOut: OutputStream) {
        upOut.write(byteArrayOf(5, 1, 0)) // VER=5, 1 metode: no-auth (0x00)
        upOut.flush()
        val greet = readN(upIn, 2)
        if (greet[0].toInt() != 5) throw IllegalStateException("ujung terowongan menolak greeting")
        when (greet[1].toInt() and 0xff) {
            0 -> { /* tanpa login — lanjut */ }
            2 -> throw IllegalStateException("ujung terowongan masih minta login (config proxy VPS lama — matikan auth-nya)")
            0xff -> throw IllegalStateException("ujung terowongan menolak method tanpa login")
            else -> throw IllegalStateException("ujung terowongan membalas method tak dikenal")
        }
    }

    /**
     * UDP ASSOCIATE (RFC 1928). hev meneruskan UDP dari TUN (termasuk
     * query DNS HP) ke relay ini. Alamat+port yang diminta client
     * (biasanya 0.0.0.0:0) dibaca lalu diabaikan.
     *
     * Pola v1 (soket per asosiasi): tiap ASSOCIATE bikin DatagramSocket
     * BARU (bind 127.0.0.1:0) + thread watcher "socks5-udp-watch" yang
     * menutup soket saat kontrol EOF. Loop receive jalan di thread
     * koneksi ini sendiri ("local-conn") dan membalas langsung ke
     * pengirim datagram (pkt.address:pkt.port). Balasan engine
     * [IP sumber 4B][port sumber 2B][payload] datang kembali ke soket
     * asosiasi ini juga (dibedakan dari datagram HP lewat alamat
     * sumber 127.0.0.1:18081) lalu dibungkus jadi balasan UDP SOCKS5
     * ke pengirim terakhir. Karena tiap asosiasi punya soketnya
     * sendiri, balasan tidak mungkin nyasar ke asosiasi lain walau
     * dua kueri DNS tumpang tindih — bug peta bersama v2 tidak ada
     * di sini. Tiap asosiasi = 1 soket + 2 thread sampai kontrol EOF,
     * persis seperti v1 yang terbukti jalan.
     *
     * Asosiasi hidup selama koneksi TCP kontrol masih terbuka (pola
     * v1): begitu kontrol putus, watcher menutup soket UDP, loop
     * receive berhenti, dan finally di handle() menutup client —
     * persis saat asosiasi berakhir (close idempotent, aman).
     * Loop keluar cepat saat stop(): soTimeout 1 detik, tiap iterasi
     * memeriksa `stopped` / client tertutup.
     */
    private fun handleUdpAssociate(client: Socket, input: InputStream, output: OutputStream, atyp: Int) {
        when (atyp) {
            1 -> readN(input, 4)
            3 -> {
                val len = readN(input, 1)[0].toInt() and 0xff
                readN(input, len)
            }
            4 -> readN(input, 16)
            else -> { client.close(); return }
        }
        readN(input, 2) // port permintaan, diabaikan
        val udp = DatagramSocket(null)
        try {
            udp.reuseAddress = true
            udp.bind(InetSocketAddress("127.0.0.1", 0))
            udp.soTimeout = 1000
            val relayPort = udp.localPort
            output.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1,
                ((relayPort shr 8) and 0xff).toByte(), (relayPort and 0xff).toByte()))
            output.flush()
            udpAssocOpened.incrementAndGet()
            // Watcher: catat EOF kontrol, JANGAN langsung tutup soket
            // UDP. Klien tun2socks bisa half-close TCP kontrol
            // sesudah ASSOCIATE; menutup soket saat itu juga membunuh
            // aliran UDP panjang (handshake TURN/STUN) sebelum
            // balasannya pulang, sementara kueri DNS pendek tetap
            // sempat lolos karena balasan datang sebelum EOF diproses.
            // Loop di bawah menutup asosiasi sesudah EOF + 120 detik
            // tanpa paket, atau 300 detik idle total.
            val controlEof = java.util.concurrent.atomic.AtomicBoolean(false)
            thread(name = "socks5-udp-watch") {
                try {
                    while (input.read() >= 0) { }
                } catch (_: Exception) {
                } finally {
                    controlEof.set(true)
                }
            }
            val buf = ByteArray(65535)
            // Peta tujuan -> pengirim di asosiasi ini. Satu asosiasi
            // bisa dipakai hev untuk banyak aliran (fullcone NAT),
            // jadi balasan engine dicocokkan dari IP:port sumbernya
            // ke pengirim yang menembak tujuan itu — bukan sekadar
            // pengirim terakhir, yang membuat balasan aliran lain
            // nyasar. lastSender hanya cadangan bila tujuan balasan
            // belum terdaftar (mis. resolve domain masih berjalan).
            val senderByDest = ConcurrentHashMap<String, InetSocketAddress>()
            var lastSender: InetSocketAddress? = null
            var lastPacketMs = System.currentTimeMillis()
            while (!stopped) {
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    udp.receive(pkt)
                } catch (e: SocketTimeoutException) {
                    val idleMs = System.currentTimeMillis() - lastPacketMs
                    if (idleMs > 300_000) break
                    if (controlEof.get() && idleMs > 120_000) break
                    continue
                } catch (_: Exception) {
                    break // soket ditutup (watcher / stop)
                }
                val len = pkt.length
                if (len == 0) continue
                lastPacketMs = System.currentTimeMillis()
                if (pkt.port == TUNNEL_UDP_RELAY_PORT &&
                    pkt.address?.hostAddress == "127.0.0.1") {
                    // Balasan engine -> bungkus jadi datagram UDP
                    // SOCKS5, kirim ke pengirim datagram HP.
                    val srcKey = if (len >= 6) {
                        val ip = (0..3).joinToString(".") {
                            (pkt.data[it].toInt() and 0xff).toString()
                        }
                        val port = ((pkt.data[4].toInt() and 0xff) shl 8) or
                            (pkt.data[5].toInt() and 0xff)
                        "$ip:$port"
                    } else null
                    val sender = (srcKey?.let { senderByDest[it] }) ?: lastSender ?: continue
                    val resp = buildSocksUdpReply(pkt.data, len) ?: continue
                    try {
                        udp.send(DatagramPacket(resp, resp.size, sender.address, sender.port))
                        udpReplies.incrementAndGet()
                    } catch (_: Exception) {
                        break
                    }
                } else {
                    // Datagram HP -> parse, kirim ke engine 18081.
                    udpClientDatagrams.incrementAndGet()
                    lastSender = InetSocketAddress(pkt.address, pkt.port)
                    val parsed = parseClientDatagram(pkt.data, len)
                    if (parsed == null) {
                        udpDropped.incrementAndGet()
                        continue
                    }
                    if (parsed.destPort == 3478 || parsed.destPort == 5349) {
                        udpVoiceSeen.incrementAndGet()
                    }
                    if (!parsed.isDomain) {
                        if (senderByDest.size > 512) senderByDest.clear()
                        senderByDest["${parsed.host}:${parsed.destPort}"] = lastSender!!
                    }
                    if (parsed.isDomain) {
                        // Nama domain: resolve dulu jadi IP (engine
                        // hanya terima IPv4). Dijalankan di pool
                        // terpisah, bukan di loop receive.
                        val replyTo = lastSender
                        dnsResolvePool.execute {
                            try {
                                // Pilih hasil IPv4 saja: mesin
                                // datagram hanya IPv4, alamat IPv6
                                // hasil resolve tidak bisa diteruskan.
                                val ip = InetAddress.getAllByName(parsed.host)
                                    .firstOrNull { it.address.size == 4 }
                                    ?.hostAddress ?: return@execute
                                if (replyTo != null) {
                                    senderByDest["$ip:${parsed.destPort}"] = replyTo
                                }
                                sendToRelay(udp, ip, parsed.destPort, parsed.payload, replyTo)
                            } catch (_: Exception) { }
                        }
                    } else {
                        sendToRelay(udp, parsed.host, parsed.destPort, parsed.payload, lastSender)
                    }
                }
            }
        } catch (e: Exception) {
            // Gagal buka relay / tulis balasan: bersih-bersih di finally.
        } finally {
            try { udp.close() } catch (_: Exception) {}
            try { client.close() } catch (_: Exception) {}
        }
    }

    /** Hasil parse satu datagram UDP SOCKS dari HP. */
    private data class ParsedUdpDatagram(
        val host: String,
        val isDomain: Boolean,
        val destPort: Int,
        val payload: ByteArray
    )

    /**
     * Parse satu datagram UDP SOCKS (RFC 1928): RSV(2) FRAG(1) ATYP(1)
     * DST.ADDR DST.PORT DATA. Return null bila dibuang (header tak muat,
     * FRAG != 0, IPv6 asli — mesin datagram hanya IPv4, jadi IPv6
     * asli tidak bisa diteruskan dan dihitung di udpIpv6Dropped,
     * bukan dibuang diam-diam tanpa jejak). IPv6 bentuk IPv4-mapped
     * (::ffff:a.b.c.d) diturunkan jadi IPv4 biasa. Nama domain
     * (ATYP 3) dikembalikan apa adanya (isDomain = true) supaya
     * pemanggil me-resolve dulu.
     */
    private fun parseClientDatagram(data: ByteArray, len: Int): ParsedUdpDatagram? {
        if (len < 4 + 1 + 2) return null // header minimal tak muat
        if (data[2].toInt() != 0) return null // FRAG != 0: buang
        val atyp = data[3].toInt()
        var off = 4
        var isDomain = false
        val host: String = when (atyp) {
            1 -> {
                if (len < off + 4 + 2) return null
                val h = (0..3).joinToString(".") { (data[off + it].toInt() and 0xff).toString() }
                off += 4
                h
            }
            3 -> {
                if (len < off + 1) return null
                val n = data[off].toInt() and 0xff
                if (len < off + 1 + n + 2) return null
                val h = String(data, off + 1, n, Charsets.UTF_8)
                off += 1 + n
                isDomain = true
                h
            }
            4 -> {
                if (len < off + 16 + 2) return null
                val mapped = isIpv4Mapped(data.copyOfRange(off, off + 16))
                off += 16
                if (mapped == null) {
                    // IPv6 asli: tidak ada jalan egress datagram
                    // untuknya. Dihitung, lalu dibuang — aplikasi
                    // yang dapat jawaban AAAA kosong lokal (lihat
                    // sendToRelay) akan memilih alamat IPv4-nya.
                    udpIpv6Dropped.incrementAndGet()
                    return null
                }
                mapped.joinToString(".") { (it.toInt() and 0xff).toString() }
            }
            else -> return null
        }
        if (len < off + 2) return null
        val destPort = ((data[off].toInt() and 0xff) shl 8) or (data[off + 1].toInt() and 0xff)
        if (destPort == 0) return null
        off += 2
        val payload = data.copyOfRange(off, len)
        if (payload.isEmpty()) return null
        return ParsedUdpDatagram(host, isDomain, destPort, payload)
    }

    /**
     * Balasan engine [IP sumber 4B][port sumber 2B][payload] -> datagram
     * UDP SOCKS5 lengkap (RSV 0,0 + FRAG 0 + ATYP 1 + IP/port sumber +
     * payload). Return null bila frame tak muat.
     */
    private fun buildSocksUdpReply(data: ByteArray, len: Int): ByteArray? {
        if (len < 6) return null
        val payload = data.copyOfRange(6, len)
        return byteArrayOf(0, 0, 0, 1) + data.copyOfRange(0, 6) + payload
    }

    /**
     * Kirim satu datagram ke relay engine. Tujuan DNS yang tidak bisa
     * dijangkau VPS (IP lokal, CGNAT, link-local, 0.0.0.0/8, broadcast,
     * IPv6, nama host — lihat isPublicIpv4) diganti 1.1.1.1 dulu — VPS
     * tidak bisa menjangkau alamat-alamat itu, dulu semua DNS gagal
     * diam-diam sementara aplikasi ber-IP langsung tetap jalan.
     * Hanya untuk port 53; UDP lain (mis. QUIC) tidak diganggu.
     *
     * Fallback DNS ke TCP (perbaikan lemot #66): bila dnsTcpFallback
     * aktif dan ini datagram DNS (port 53) dengan replyTo yang
     * diketahui, JANGAN ke engine — jawab lewat DNS-over-TCP
     * (sendDnsViaTcp). replyTo = pengirim datagram HP (lastSender):
     * balasan TCP dikirim langsung ke sana, tanpa lewat engine.
     */
    private fun sendToRelay(udp: DatagramSocket, destIp: String, destPort: Int, payload: ByteArray,
                            replyTo: InetSocketAddress? = null) {
        var targetIp = destIp
        if (destPort == 53 && !isPublicIpv4(destIp)) {
            targetIp = "1.1.1.1"
        }
        if (destPort == 53) {
            // Kueri AAAA dijawab kosong (NODATA) secara lokal,
            // tidak diteruskan ke resolver. Tunnel ini IPv4:
            // alamat IPv6 hasil resolve tidak punya jalan keluar
            // (TUN IPv4, mesin datagram IPv4), jadi aplikasi yang
            // memilih IPv6 — browser WebRTC/TURN contohnya —
            // paketnya tertahan sebelum masuk tunnel dan tesnya
            // gagal timeout. Jawaban kosong membuat aplikasi
            // langsung memilih alamat IPv4 nama yang sama, persis
            // perilaku fake-DNS aplikasi VPN lain. Hanya QTYPE
            // AAAA; kueri lain (A, HTTPS, dsb.) tidak diganggu.
            val nodata = buildAaaaNodata(payload)
            if (nodata != null) {
                dnsAaaaSuppressed.incrementAndGet()
                if (replyTo != null) {
                    // Sumber balasan harus alamat DNS yang ditembak
                    // aplikasi, bukan target pengganti 1.1.1.1 —
                    // resolver membuang jawaban dari sumber tak cocok
                    // dan tidak pernah jatuh ke IPv4.
                    val srcIp = if (destIp.split(".").size == 4) destIp else targetIp
                    val ipBytes = srcIp.split(".").mapNotNull { it.toIntOrNull()?.toByte() }
                    if (ipBytes.size == 4) {
                        val frame = ByteArray(6 + nodata.size)
                        for (i in 0..3) frame[i] = ipBytes[i]
                        frame[4] = ((destPort shr 8) and 0xff).toByte()
                        frame[5] = (destPort and 0xff).toByte()
                        nodata.copyInto(frame, 6)
                        val reply = buildSocksUdpReply(frame, frame.size)
                        if (reply != null) {
                            try {
                                udp.send(DatagramPacket(reply, reply.size,
                                    replyTo.address, replyTo.port))
                                udpReplies.incrementAndGet()
                            } catch (_: Exception) { }
                        }
                    }
                }
                return
            }
        }
        if (destPort == 53 && dnsTcpFallback && replyTo != null) {
            sendDnsViaTcp(udp, replyTo, targetIp, destPort, payload)
            return
        }
        val ipBytes = targetIp.split(".").mapNotNull { it.toIntOrNull()?.toByte() }
        if (ipBytes.size != 4) return
        val framed = ByteArray(6 + payload.size)
        for (i in 0..3) framed[i] = ipBytes[i]
        framed[4] = ((destPort shr 8) and 0xff).toByte()
        framed[5] = (destPort and 0xff).toByte()
        payload.copyInto(framed, 6)
        try {
            udp.send(DatagramPacket(framed, framed.size,
                InetSocketAddress("127.0.0.1", TUNNEL_UDP_RELAY_PORT)))
            udpForwarded.incrementAndGet()
            if (destPort == 3478 || destPort == 5349) {
                udpVoiceForwarded.incrementAndGet()
            }
        } catch (_: Exception) { }
    }

    /**
     * Bila [query] adalah kueri DNS QTYPE AAAA (28) satu pertanyaan,
     * kembalikan jawaban NODATA: ID + pertanyaan yang sama, flag
     * QR+RA (RD disalin), semua hitungan jawaban 0. Selain itu
     * null (kueri diteruskan seperti biasa). Additional/EDNS di
     * kueri tidak disalin ke jawaban.
     */
    private fun buildAaaaNodata(query: ByteArray): ByteArray? {
        if (query.size < 12 + 1 + 4) return null
        if ((query[2].toInt() and 0x80) != 0) return null // sudah jawaban
        if ((query[2].toInt() and 0x78) != 0) return null // opcode bukan QUERY
        val qd = ((query[4].toInt() and 0xff) shl 8) or (query[5].toInt() and 0xff)
        if (qd != 1) return null
        var off = 12
        while (true) {
            if (off >= query.size) return null
            val n = query[off].toInt() and 0xff
            if (n == 0) { off++; break }
            if ((n and 0xc0) != 0) return null // kompresi di kueri: bukan bentuk sah
            off += 1 + n
            if (off > query.size) return null
        }
        if (off + 4 > query.size) return null
        val qtype = ((query[off].toInt() and 0xff) shl 8) or (query[off + 1].toInt() and 0xff)
        if (qtype != 28) return null
        val question = query.copyOfRange(12, off + 4)
        val resp = ByteArray(12 + question.size)
        resp[0] = query[0]; resp[1] = query[1] // ID sama
        // QR=1, opcode 0, AA=0, TC=0, RD disalin dari kueri.
        resp[2] = (0x80 or (query[2].toInt() and 0x01)).toByte()
        resp[3] = 0x80.toByte() // RA=1, RCODE 0 (NODATA, bukan NXDOMAIN)
        resp[4] = 0; resp[5] = 1 // QDCOUNT 1; AN/NS/AR tetap 0
        question.copyInto(resp, 12)
        return resp
    }

    /** Byte IPv4 bila [a] (16 byte) berbentuk IPv4-mapped
     *  ::ffff:a.b.c.d, selain itu null. */
    private fun isIpv4Mapped(a: ByteArray): ByteArray? {
        if (a.size != 16) return null
        for (i in 0..9) if (a[i].toInt() != 0) return null
        if ((a[10].toInt() and 0xff) != 0xff || (a[11].toInt() and 0xff) != 0xff) return null
        return a.copyOfRange(12, 16)
    }

    /**
     * Jawab satu kueri DNS lewat DNS-over-TCP (fallback perbaikan
     * lemot #66): SOCKS5 CONNECT ke targetIp:53 lewat terowongan
     * 127.0.0.1:18080, kirim kueri (panjang 2 byte + pesan), baca
     * balasan, kirim balik sebagai datagram UDP SOCKS5 ke replyTo.
     * Langkahnya SAMA PERSIS dengan checkDnsViaTcp di
     * EmbengVpnService (greeting + CONNECT + framing) — sengaja
     * diduplikasi di sini supaya SocksServer tidak bergantung ke
     * service. Satu percobaan, timeout 5 detik per langkah; gagal ->
     * diam (aplikasi me-retry sendiri; watchdog probe TCP yang
     * menangkap bila terowongan beneran mati). Dijalankan di thread
     * loop asosiasi (IP) atau pool resolve (domain): satu asosiasi =
     * satu kueri, jadi blokir sesaat di sini tidak menahan kueri lain.
     */
    private fun sendDnsViaTcp(udp: DatagramSocket, replyTo: InetSocketAddress,
                              targetIp: String, destPort: Int, query: ByteArray) {
        dnsTcpTried.incrementAndGet()
        val resp = dnsOverTcp(targetIp, destPort, query) ?: return
        val ipBytes = targetIp.split(".").mapNotNull { it.toIntOrNull()?.toByte() }
        if (ipBytes.size != 4) return
        val frame = ByteArray(6 + resp.size)
        for (i in 0..3) frame[i] = ipBytes[i]
        frame[4] = ((destPort shr 8) and 0xff).toByte()
        frame[5] = (destPort and 0xff).toByte()
        resp.copyInto(frame, 6)
        val reply = buildSocksUdpReply(frame, frame.size) ?: return
        try {
            udp.send(DatagramPacket(reply, reply.size, replyTo.address, replyTo.port))
            udpReplies.incrementAndGet()
            dnsTcpOk.incrementAndGet()
        } catch (_: Exception) { }
    }

    /** DNS-over-TCP lewat SOCKS5 127.0.0.1:18080. Return balasan DNS
     *  atau null bila gagal di langkah mana pun. */
    private fun dnsOverTcp(targetIp: String, destPort: Int, query: ByteArray): ByteArray? {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", TUNNEL_TCP_PORT), 5000)
                s.soTimeout = 5000
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                out.write(byteArrayOf(5, 1, 0)); out.flush()
                val greet = readN(inp, 2)
                if (greet[0].toInt() != 5 || (greet[1].toInt() and 0xff) != 0) return null
                val ipBytes = targetIp.split(".").mapNotNull { it.toIntOrNull()?.toByte() }
                if (ipBytes.size != 4) return null
                val connReq = byteArrayOf(5, 1, 0, 1) + ipBytes.toByteArray() +
                    byteArrayOf(((destPort shr 8) and 0xff).toByte(), (destPort and 0xff).toByte())
                out.write(connReq); out.flush()
                val conn = readN(inp, 10)
                if (conn[0].toInt() != 5 || (conn[1].toInt() and 0xff) != 0) return null
                out.write(byteArrayOf((query.size shr 8).toByte(), query.size.toByte()))
                out.write(query); out.flush()
                val lenBuf = readN(inp, 2)
                val respLen = ((lenBuf[0].toInt() and 0xff) shl 8) or
                    (lenBuf[1].toInt() and 0xff)
                if (respLen < 12 || respLen > 4096) return null
                readN(inp, respLen)
            }
        } catch (_: Exception) {
            null
        }
    }

    /** True bila host adalah IPv4 privat/lokal (10/8, 172.16/12,
     *  192.168/16, 127/8). Nama domain (bukan IP) -> false. */
    private fun isPrivateIpv4(host: String): Boolean {
        val parts = host.split(".")
        if (parts.size != 4) return false
        val n = IntArray(4)
        for (i in 0..3) {
            val v = parts[i].toIntOrNull() ?: return false
            if (v < 0 || v > 255) return false
            n[i] = v
        }
        return n[0] == 10 || n[0] == 127 ||
            (n[0] == 172 && n[1] in 16..31) ||
            (n[0] == 192 && n[1] == 168)
    }

    /** True bila host adalah IPv4 publik yang bisa dijangkau VPS
     *  sebagai target DNS lewat relay. False untuk: IP privat/loopback,
     *  CGNAT 100.64/10, link-local 169.254/16, 0.0.0.0/8, broadcast,
     *  IPv6, dan nama host/non-IP. Nilai-nilai itu tidak bisa dipakai
     *  VPS (mis. IP DNS operator hanya melayani pelanggannya sendiri)
     *  sehingga query DNS dari VPS akan mati diam-diam. */
    private fun isPublicIpv4(host: String): Boolean {
        val parts = host.split(".")
        if (parts.size != 4) return false
        val n = IntArray(4)
        for (i in 0..3) {
            val v = parts[i].toIntOrNull() ?: return false
            if (v < 0 || v > 255) return false
            n[i] = v
        }
        if (n[0] == 0) return false               // 0.0.0.0/8
        if (n[0] == 10 || n[0] == 127) return false // privat + loopback
        if (n[0] == 172 && n[1] in 16..31) return false // 172.16/12
        if (n[0] == 192 && n[1] == 168) return false    // 192.168/16
        if (n[0] == 100 && n[1] in 64..127) return false // 100.64/10 CGNAT
        if (n[0] == 169 && n[1] == 254) return false    // 169.254/16
        if (n[0] == 255) return false              // 255.x.x.x broadcast
        return true
    }

    private fun pump(input: InputStream, output: OutputStream, onEnd: () -> Unit) {
        val buf = ByteArray(16384)
        try {
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                output.write(buf, 0, n)
                output.flush()
            }
        } catch (_: Exception) {
        } finally {
            onEnd()
        }
    }

    private fun readN(input: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(buf, off, n - off)
            if (r < 0) throw IllegalStateException("EOF")
            off += r
        }
        return buf
    }
}
