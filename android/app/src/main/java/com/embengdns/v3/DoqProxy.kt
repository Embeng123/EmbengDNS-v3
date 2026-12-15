package com.embengdns.v3

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicLong

/**
 * EmbengDNS v3 (khusus ilped): jembatan transport DoQ.
 *
 * Mesin C v2 TIDAK diubah: ia tetap mengirim kueri DNS wire-format lewat
 * UDP ke "resolver" — di v3 resolver itu adalah proxy lokal ini
 * (127.0.0.1:18082). Proxy meneruskan tiap kueri lewat DNS-over-QUIC
 * (RFC 9250) ke penyedia DoQ terpilih (ALPN "doq"),
 * satu stream QUIC per kueri, lalu mengembalikan jawaban sebagai paket
 * UDP ke mesin. Server VPS tetap UDP 53, PSK/ENet sama persis.
 *
 * Aturan RFC 9250 yang ditangani di sini:
 * - DNS Message ID di atas DoQ WAJIB 0: ID asli mesin disimpan, di-nol-kan
 *   saat kirim, dipulihkan di jawaban (pencocokan lewat stream, bukan ID).
 * - Framing stream: prefix panjang 2 byte big-endian + pesan DNS.
 *
 * Fallback: bila DoQ gagal beruntun, kueri diteruskan lewat UDP biasa ke
 * resolver cadangan (bawaan 8.8.8.8:53 — delegasi Google terbukti jalan
 * di ilped walau DNSTT-nya macet) selama masa cooldown, lalu DoQ dicoba
 * lagi. Mesin tidak pernah tahu bedanya.
 *
 * Soket QUIC dibuat library di dalam proses aplikasi; aplikasi sudah
 * dikecualikan dari TUN (addDisallowedApplication), jadi trafik DoQ
 * tidak masuk tunnel sendiri.
 */
interface DoqClient {
    /** Kirim satu kueri DNS (ID sudah 0) dan tunggu jawabannya. Null = gagal/timeout. */
    fun query(wire: ByteArray, timeoutMs: Int): ByteArray?
    fun close()
}

class DoqProxy(
    private val doq: DoqClient,
    private val listenPort: Int = 18082,
    private val fallbackHost: String = "8.8.8.8",
    private val fallbackPort: Int = 53,
    /** Label resolver utama untuk log perpindahan fallback. */
    private val label: String = "resolver",
) {
    @Volatile private var running = false
    private var socket: DatagramSocket? = null
    private var thread: Thread? = null
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "doq-proxy").apply { isDaemon = true }
    }
    // Batas stream QUIC bersamaan: batas stream penyedia tidak diketahui;
    // kelebihan kueri dibuang (mesin polling/retry sendiri), bukan diantre
    // sampai basi.
    private val inFlight = Semaphore(64)
    @Volatile private var doqDownUntilMs = 0L
    @Volatile private var consecutiveFailures = 0
    // Perpindahan fallback/pulih dicatat sekali per perubahan
    // keadaan, bukan per kueri.
    private val fallbackLogged =
        java.util.concurrent.atomic.AtomicBoolean(false)

    // Counter internal saja — tidak tampil di UI/log share.
    val statDoqOk = AtomicLong(0)
    val statDoqFail = AtomicLong(0)
    val statFallback = AtomicLong(0)
    val statDropped = AtomicLong(0)

    fun start(): Boolean {
        if (running) return true
        val s = try {
            DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), listenPort))
        } catch (_: Exception) {
            return false
        }
        s.receiveBufferSize = 1 shl 20
        socket = s
        running = true
        thread = Thread({ loop(s) }, "doq-proxy-recv").apply { isDaemon = true; start() }
        return true
    }

    fun stop() {
        running = false
        try { socket?.close() } catch (_: Exception) {}
        socket = null
        try { doq.close() } catch (_: Exception) {}
        pool.shutdownNow()
    }

    private fun loop(s: DatagramSocket) {
        val buf = ByteArray(65535)
        while (running) {
            val pkt = DatagramPacket(buf, buf.size)
            try {
                s.receive(pkt)
            } catch (_: Exception) {
                if (running) continue else break
            }
            val query = pkt.data.copyOfRange(pkt.offset, pkt.offset + pkt.length)
            val sender = InetSocketAddress(pkt.address, pkt.port)
            if (query.size < 12) { statDropped.incrementAndGet(); continue }
            if (!inFlight.tryAcquire()) { statDropped.incrementAndGet(); continue }
            pool.execute {
                try {
                    val answer = exchange(query)
                    if (answer != null) {
                        try { s.send(DatagramPacket(answer, answer.size, sender)) } catch (_: Exception) {}
                    }
                } finally {
                    inFlight.release()
                }
            }
        }
    }

    private fun exchange(query: ByteArray): ByteArray? {
        val now = System.currentTimeMillis()
        if (now >= doqDownUntilMs) {
            val idHi = query[0]; val idLo = query[1]
            val doqQuery = query.copyOf()
            doqQuery[0] = 0; doqQuery[1] = 0 // RFC 9250: ID wajib 0
            val resp = try { doq.query(doqQuery, QUERY_TIMEOUT_MS) } catch (_: Exception) { null }
            if (resp != null && resp.size >= 12) {
                consecutiveFailures = 0
                if (fallbackLogged.compareAndSet(true, false)) {
                    TunnelLog.add("Resolver $label pulih.")
                }
                statDoqOk.incrementAndGet()
                val out = resp.copyOf()
                out[0] = idHi; out[1] = idLo // pulihkan ID mesin
                return out
            }
            statDoqFail.incrementAndGet()
            if (++consecutiveFailures >= FAILURES_BEFORE_FALLBACK) {
                doqDownUntilMs = now + FALLBACK_COOLDOWN_MS
                consecutiveFailures = 0
                if (fallbackLogged.compareAndSet(false, true)) {
                    TunnelLog.add(
                        "Resolver $label gagal — fallback " +
                        "udp://$fallbackHost:$fallbackPort " +
                        "selama ${FALLBACK_COOLDOWN_MS / 1000} detik."
                    )
                }
            }
            // Kueri ini tetap dicoba lewat fallback di bawah supaya
            // handshake tidak menunggu cooldown.
        }
        statFallback.incrementAndGet()
        return udpExchange(query)
    }

    private fun udpExchange(query: ByteArray): ByteArray? {
        return try {
            DatagramSocket().use { udp ->
                udp.soTimeout = QUERY_TIMEOUT_MS
                val addr = InetSocketAddress(InetAddress.getByName(fallbackHost), fallbackPort)
                udp.send(DatagramPacket(query, query.size, addr))
                val buf = ByteArray(65535)
                val pkt = DatagramPacket(buf, buf.size)
                udp.receive(pkt)
                pkt.data.copyOfRange(pkt.offset, pkt.offset + pkt.length)
            }
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        const val QUERY_TIMEOUT_MS = 4000
        const val FAILURES_BEFORE_FALLBACK = 3
        const val FALLBACK_COOLDOWN_MS = 60_000L
    }
}

/** Framing DoQ murni (dipisah supaya bisa dites tanpa jaringan). */
object DoqFraming {
    fun frame(wire: ByteArray): ByteArray {
        require(wire.size in 1..65535)
        val out = ByteArray(wire.size + 2)
        out[0] = (wire.size ushr 8).toByte()
        out[1] = wire.size.toByte()
        wire.copyInto(out, 2)
        return out
    }

    /** Baca satu pesan berframing dari stream; null bila EOF/korup. */
    fun readFramed(read: (ByteArray, Int, Int) -> Int): ByteArray? {
        val hdr = ByteArray(2)
        if (!readFully(read, hdr)) return null
        val len = ((hdr[0].toInt() and 0xFF) shl 8) or (hdr[1].toInt() and 0xFF)
        if (len < 12) return null
        val body = ByteArray(len)
        if (!readFully(read, body)) return null
        return body
    }

    private fun readFully(read: (ByteArray, Int, Int) -> Int, buf: ByteArray): Boolean {
        var off = 0
        while (off < buf.size) {
            val n = try { read(buf, off, buf.size - off) } catch (_: Exception) { -1 }
            if (n <= 0) return false
            off += n
        }
        return true
    }
}
