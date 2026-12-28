// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Touhid Shaikh

package com.touhidshaikh.idbeam.core

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

class PairResult(val deviceId: String, val user: String, val hostName: String, val hostFp: String)

class NotPairedException : IOException("This phone is no longer paired with the PC")

/** A TLS connection to one PC. There is no CA: the PC's certificate is pinned at pairing. */
class HostLink private constructor(private val channel: Channel, val hostFp: String) : Closeable {
    private val input = channel.input.buffered()
    private val output = channel.output
    private val partial = ByteArrayOutputStream()

    lateinit var hostName: String
        private set
    lateinit var sessionNonce: String
        private set

    fun send(m: JSONObject) {
        val b = (m.toString() + "\n").toByteArray()
        synchronized(output) {
            output.write(b)
            output.flush()
        }
    }

    /** Reads one message, or throws if the PC is silent for [timeoutMs]. */
    fun receive(timeoutMs: Int): JSONObject {
        channel.limit(timeoutMs)
        while (true) {
            val c = input.read()
            if (c < 0) throw IOException("The PC closed the connection")
            if (c == '\n'.code) break
            partial.write(c)
            if (partial.size() > Protocol.MAX_FRAME) throw IOException("Message too long")
        }
        val line = partial.toString("UTF-8")
        partial.reset()
        return JSONObject(line)
    }

    /**
     * Proves which phone this is. Returns true if the PC already knows a watch.
     * A [presence] link carries no requests: it only shows that the phone is near.
     */
    fun authenticate(deviceId: String, sign: (ByteArray) -> ByteArray, presence: Boolean = false): Boolean {
        send(
            JSONObject().put("t", "auth").put("device", deviceId).put("role", if (presence) "presence" else "")
                .put("sig", Protocol.b64(sign(Protocol.authMessage(hostFp, sessionNonce))))
        )
        val r = receive(HANDSHAKE_MS)
        if (r.optString("text") == "not_paired") throw NotPairedException()
        if (r.optString("t") != "ready") throw IOException("The PC refused the connection")
        return r.optBoolean("watch")
    }

    /** Runs pairing. [showCode] gets the digits the user must type on the PC. */
    fun pair(name: String, approveKey: String, transportKey: String, sshKey: String, showCode: (String) -> Unit): PairResult {
        val nonce = Protocol.randomNonce()
        send(
            JSONObject().put("t", "pair_commit")
                .put("commit", Protocol.commitment(nonce, approveKey, transportKey, sshKey, name))
        )
        val r = receive(HANDSHAKE_MS)
        if (r.optString("t") != "pair_nonce") throw IOException(pairError(r.optString("text")))
        val pcNonce = r.getString("nonce")
        send(
            JSONObject().put("t", "pair_reveal").put("nonce", nonce).put("name", name)
                .put("approve_key", approveKey).put("transport_key", transportKey).put("ssh_key", sshKey)
        )
        showCode(Protocol.pairCode(hostFp, approveKey, transportKey, sshKey, nonce, pcNonce, name))
        val done = receive(130_000)
        if (done.optString("t") != "pair_ok") throw IOException(pairError(done.optString("text")))
        return PairResult(done.getString("device"), done.getString("user"), hostName, hostFp)
    }

    private fun pairError(code: String) = when (code) {
        "pairing_closed" -> "The PC is not in pairing mode. Run: sudo idbeam pair"
        else -> "Pairing failed. Start again on the PC."
    }

    fun seen(id: String) = send(JSONObject().put("t", "seen").put("id", id))
    fun pong() = send(JSONObject().put("t", "pong"))
    fun action(kind: String) = send(JSONObject().put("t", "action").put("kind", kind))
    /** Tells the PC to forget this phone. It can only remove itself. */
    fun unpair() = send(JSONObject().put("t", "unpair"))
    fun removeWatch() = send(JSONObject().put("t", "remove_watch"))

    fun respond(id: String, decision: String, match: String = "", signer: String = "phone", sig: String = "", reason: String = "") =
        send(
            JSONObject().put("t", "respond").put("id", id).put("decision", decision)
                .put("match", match).put("signer", signer).put("sig", sig).put("reason", reason)
        )

    fun enrollWatch(payload: String, sig: String) =
        send(JSONObject().put("t", "enroll_watch").put("payload", payload).put("sig", sig))

    override fun close() {
        try {
            channel.close()
        } catch (_: IOException) {
        }
    }

    private class SocketChannel(private val s: SSLSocket) : Channel {
        override val input get() = s.inputStream
        override val output get() = s.outputStream
        override fun limit(ms: Int) { s.soTimeout = ms }
        override fun close() = s.close()
    }

    /** Reads the greeting that starts every connection. */
    private fun greet(): HostLink {
        val hello = receive(HANDSHAKE_MS)
        if (hello.optString("t") != "hello" || hello.optInt("v") != Protocol.VERSION)
            throw IOException("The PC runs an incompatible version")
        hostName = hello.getString("host")
        sessionNonce = hello.getString("nonce")
        return this
    }

    /** Accepts exactly one certificate, or records an unknown one while pairing. */
    private class Pin(private val expected: String?) : X509TrustManager {
        var seen: String? = null
        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
            val fp = Protocol.hex(Protocol.sha256(chain[0].encoded))
            if (expected != null && fp != expected) throw CertificateException("This is not the paired PC")
            seen = fp
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) =
            throw CertificateException()

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    companion object {
        private const val HANDSHAKE_MS = 10_000

        /**
         * Pass [expectedFp] once paired. During pairing it is null, and the
         * six-digit code is what proves the certificate is the right one.
         */
        fun open(address: String, port: Int, expectedFp: String?): HostLink {
            val pin = Pin(expectedFp)
            val tls = context(pin)
            val raw = Socket()
            try {
                raw.connect(InetSocketAddress(address, port), 5_000)
                raw.tcpNoDelay = true
                raw.soTimeout = HANDSHAKE_MS
                val s = tls.socketFactory.createSocket(raw, address, port, true) as SSLSocket
                s.enabledProtocols = arrayOf("TLSv1.3")
                s.startHandshake()
                return HostLink(SocketChannel(s), pin.seen ?: throw IOException("The PC sent no certificate")).greet()
            } catch (e: Exception) {
                raw.close()
                throw e
            }
        }

        private fun context(pin: Pin) = SSLContext.getInstance("TLS").apply { init(null, arrayOf(pin), null) }

        /** The same protection over a stream that is already open, such as Bluetooth. */
        fun over(input: InputStream, output: OutputStream, raw: Closeable, expectedFp: String?): HostLink {
            val pin = Pin(expectedFp)
            val engine = context(pin).createSSLEngine()
            engine.useClientMode = true
            engine.enabledProtocols = arrayOf("TLSv1.3")
            try {
                val tls = StreamTls(input, output, raw, engine)
                tls.limit(HANDSHAKE_MS)
                tls.handshake()
                return HostLink(tls, pin.seen ?: throw IOException("The PC sent no certificate")).greet()
            } catch (e: Exception) {
                raw.close()
                throw e
            }
        }
    }
}
