package com.embengdns.v3

import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Resolver manual lengkap (2026-12-15): pilihan dropdown hanya
 * UDP/TCP, transport lain hanya lewat kolom Manual dengan format:
 *   udp://8.8.8.8            tcp://8.8.8.8
 *   dot://dns.example        doh://dns.example/dns-query
 *   doq://dns.example        doh3://dns.example/dns-query
 * Port boleh ditulis (tcp://8.8.8.8:53, doq://dns.example:853,
 * doh3://dns.example:443/dns-query), IPv6 pakai kurung siku
 * (udp://[2001:4860:4860::8888]). Alias: tls:// = DoT,
 * https:// = DoH, quic:// = DoQ, h3:// = DoH3. IP polos = UDP.
 * Kata lama "doq"/"doh3" (link/akun lama) tetap terbaca sebagai
 * bawaan tersembunyi yang sama seperti sebelumnya.
 *
 * Mesin C tidak berubah: UDP langsung ke resolver, transport lain
 * lewat proxy lokal 127.0.0.1:18082 (DoqProxy) yang meneruskan
 * kueri wire-format apa adanya.
 */
enum class ResolverKind { AUTO, DIRECT, UDP, TCP, DOT, DOH, DOQ, DOH3 }

data class ResolverSpec(
    val kind: ResolverKind,
    val host: String = "",
    val port: Int = 53,
    val path: String = "/dns-query",
    /** true = kata lama "doq"/"doh3" tanpa host (bawaan lama). */
    val legacyDefault: Boolean = false,
) {
    /** Label log aman: skema saja, tanpa nama penyedia/host. */
    val logLabel: String
        get() = when (kind) {
            ResolverKind.AUTO -> "auto"
            ResolverKind.DIRECT -> "langsung"
            ResolverKind.UDP -> "udp://$host:$port"
            ResolverKind.TCP -> "tcp://$host:$port"
            ResolverKind.DOT -> "dot"
            ResolverKind.DOH -> "doh"
            ResolverKind.DOQ -> "doq"
            ResolverKind.DOH3 -> "doh3"
        }

    val needsProxy: Boolean
        get() = kind == ResolverKind.TCP || kind == ResolverKind.DOT ||
            kind == ResolverKind.DOH || kind == ResolverKind.DOQ ||
            kind == ResolverKind.DOH3

    companion object {
        fun parse(raw: String): ResolverSpec {
            // Toleransi label dropdown yang ikut tersimpan
            // ("8.8.8.8 (UDP)" / "8.8.8.8 (TCP)") dan spasi liar:
            // tanpa ini host jadi tidak valid dan tunnel mati
            // diam-diam tanpa query sampai ke server.
            var r = raw.trim()
            if (r.endsWith(" (UDP)", ignoreCase = true)) {
                r = r.dropLast(6).trim()
            } else if (r.endsWith(" (TCP)", ignoreCase = true)) {
                r = "tcp://" + r.dropLast(6).trim()
            }
            if (r.isEmpty()) return ResolverSpec(ResolverKind.DIRECT)
            when (r.lowercase()) {
                "auto" -> return ResolverSpec(ResolverKind.AUTO)
                "doq" -> return ResolverSpec(ResolverKind.DOQ, legacyDefault = true)
                "doh3" -> return ResolverSpec(ResolverKind.DOH3, legacyDefault = true)
                "doh" -> return ResolverSpec(ResolverKind.DOH, "dns.google", 443)
                "dot" -> return ResolverSpec(ResolverKind.DOT, "dns.google", 853)
            }
            val schemeEnd = r.indexOf("://")
            if (schemeEnd <= 0) {
                // IP/hostname polos (boleh IP:port) = UDP, perilaku lama.
                val (host, port) = splitHostPort(r, 53)
                // Host rusak (spasi/karakter liar) jangan diteruskan
                // ke mesin: jatuh ke Auto (DNS operator) yang terbukti.
                if (host.isEmpty() || host.any { it.isWhitespace() }) {
                    return ResolverSpec(ResolverKind.AUTO)
                }
                return ResolverSpec(ResolverKind.UDP, host, port)
            }
            val scheme = r.substring(0, schemeEnd).lowercase()
            val rest = r.substring(schemeEnd + 3)
            val kind = when (scheme) {
                "udp", "dns" -> ResolverKind.UDP
                "tcp" -> ResolverKind.TCP
                "dot", "tls" -> ResolverKind.DOT
                "doh", "https" -> ResolverKind.DOH
                "doq", "quic" -> ResolverKind.DOQ
                "doh3", "h3" -> ResolverKind.DOH3
                // Skema tidak dikenal: perlakukan seluruhnya sebagai
                // host UDP (perilaku lama), bukan diam-diam gagal.
                else -> {
                    val (host, port) = splitHostPort(r, 53)
                    return ResolverSpec(ResolverKind.UDP, host, port)
                }
            }
            val defaultPort = when (kind) {
                ResolverKind.UDP, ResolverKind.TCP -> 53
                ResolverKind.DOT, ResolverKind.DOQ -> 853
                else -> 443
            }
            val slash = rest.indexOf('/')
            val authority = if (slash >= 0) rest.substring(0, slash) else rest
            var path = if (slash >= 0) rest.substring(slash) else "/dns-query"
            if (path.isEmpty() || path == "/") path = "/dns-query"
            val (host, port) = splitHostPort(authority, defaultPort)
            return ResolverSpec(kind, host, port, path)
        }

        /** "host", "host:port", "[ipv6]", "[ipv6]:port" -> host to port. */
        private fun splitHostPort(s: String, defaultPort: Int): Pair<String, Int> {
            val t = s.trim()
            if (t.startsWith("[")) {
                val close = t.indexOf(']')
                if (close > 0) {
                    val host = t.substring(1, close)
                    val port = t.substring(close + 1).removePrefix(":")
                        .toIntOrNull() ?: defaultPort
                    return host to port
                }
            }
            val colon = t.lastIndexOf(':')
            // Satu titik dua saja = pemisah port; banyak = IPv6 polos.
            if (colon > 0 && t.indexOf(':') == colon) {
                val port = t.substring(colon + 1).toIntOrNull()
                if (port != null) return t.substring(0, colon) to port
            }
            return t to defaultPort
        }
    }
}

/** Buat klien proxy untuk spec yang needsProxy; null bila tidak perlu. */
fun makeResolverClient(spec: ResolverSpec): DoqClient? = when (spec.kind) {
    ResolverKind.TCP -> TcpDnsClient(spec.host, spec.port, tls = false)
    ResolverKind.DOT -> TcpDnsClient(spec.host, spec.port, tls = true)
    ResolverKind.DOH -> DohClient(spec.host, spec.port, spec.path)
    ResolverKind.DOQ ->
        if (spec.legacyDefault) KwikDoqClient()
        else KwikDoqClient(host = spec.host, port = spec.port, sni = spec.host)
    ResolverKind.DOH3 ->
        if (spec.legacyDefault) {
            // Bawaan lama: DoH3 utama, gagal per kueri jatuh ke DoQ.
            FallbackDnsClient(Doh3Client(), KwikDoqClient())
        } else {
            // Manual lengkap: host/port/path dari isian; cadangan
            // DoQ ke host yang sama (port 853) bila HTTP/3 gagal.
            FallbackDnsClient(
                Doh3Client(sni = spec.host, port = spec.port, path = spec.path),
                KwikDoqClient(host = spec.host, port = 853, sni = spec.host),
            )
        }
    else -> null
}

/**
 * DNS-over-TCP (RFC 1035 §4.2.2) dan DNS-over-TLS (RFC 7858):
 * framing panjang 2 byte, sama seperti DoQ. Pool koneksi persisten
 * (8) karena ID DNS di-nol-kan proxy — satu koneksi hanya boleh
 * melayani satu kueri pada satu waktu supaya jawaban tidak tertukar.
 */
class TcpDnsClient(
    private val host: String,
    private val port: Int,
    private val tls: Boolean,
) : DoqClient {

    private val pool = ArrayBlockingQueue<Socket>(POOL_SIZE)
    private val permits = Semaphore(POOL_SIZE)
    @Volatile private var closed = false

    override fun query(wire: ByteArray, timeoutMs: Int): ByteArray? {
        if (closed) return null
        // Batas koneksi bersamaan = ukuran pool: kelebihan kueri
        // gagal cepat (proxy fallback UDP) daripada membuka soket
        // tanpa batas dan menggantung handshake.
        if (!permits.tryAcquire(timeoutMs.toLong(), TimeUnit.MILLISECONDS)) return null
        try {
        val sock = borrow(timeoutMs) ?: return null
        var ok = false
        try {
            sock.soTimeout = timeoutMs
            val out = sock.getOutputStream()
            out.write(DoqFraming.frame(wire))
            out.flush()
            val input: InputStream = sock.getInputStream()
            val resp = DoqFraming.readFramed { b, off, len -> input.read(b, off, len) }
            ok = resp != null
            return resp
        } catch (_: Exception) {
            return null
        } finally {
            if (ok && !closed) {
                if (!pool.offer(sock)) closeQuiet(sock)
            } else {
                closeQuiet(sock)
            }
        }
        } finally {
            permits.release()
        }
    }

    private fun borrow(timeoutMs: Int): Socket? {
        pool.poll()?.let { if (!it.isClosed && it.isConnected) return it else closeQuiet(it) }
        return connect(timeoutMs) ?: try {
            pool.poll(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        } catch (_: Exception) { null }
    }

    private fun connect(timeoutMs: Int): Socket? {
        return try {
            val plain = Socket()
            plain.tcpNoDelay = true
            plain.connect(InetSocketAddress(host, port), minOf(timeoutMs, 1500))
            if (!tls) return plain
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = factory.createSocket(plain, host, port, true) as SSLSocket
            // SNI + verifikasi nama host (DoT butuh nama, bukan IP
            // polos, supaya sertifikat cocok).
            val params = ssl.sslParameters
            params.serverNames = listOf(SNIHostName(host))
            params.endpointIdentificationAlgorithm = "HTTPS"
            ssl.sslParameters = params
            ssl.soTimeout = timeoutMs
            ssl.startHandshake()
            ssl
        } catch (_: Exception) {
            null
        }
    }

    override fun close() {
        closed = true
        while (true) {
            val s = pool.poll() ?: break
            closeQuiet(s)
        }
    }

    private fun closeQuiet(s: Socket) {
        try { s.close() } catch (_: Exception) {}
    }

    companion object { const val POOL_SIZE = 8 }
}

/**
 * DNS-over-HTTPS biasa (RFC 8484, HTTP/1.1 atau HTTP/2 bawaan
 * Android): POST application/dns-message. Nama host wajib supaya
 * sertifikat cocok; IP polos umumnya ditolak verifikasi.
 */
class DohClient(
    private val host: String,
    private val port: Int = 443,
    private val path: String = "/dns-query",
) : DoqClient {

    override fun query(wire: ByteArray, timeoutMs: Int): ByteArray? {
        val authority = if (':' in host) "[$host]" else host
        val url = URL("https://$authority:$port$path")
        var conn: HttpURLConnection? = null
        return try {
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                doOutput = true
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
                setFixedLengthStreamingMode(wire.size)
            }
            conn.outputStream.use { it.write(wire) }
            if (conn.responseCode != 200) return null
            val body = conn.inputStream.use { it.readBytes() }
            if (body.size >= 12) body else null
        } catch (_: Exception) {
            null
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    override fun close() { /* tanpa koneksi persisten milik sendiri */ }
}
