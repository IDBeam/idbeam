// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Touhid Shaikh

package com.touhidshaikh.idbeam.core

import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult.HandshakeStatus
import javax.net.ssl.SSLEngineResult.Status

/** Where a [HostLink] reads and writes, whatever carries the bytes. */
internal interface Channel : Closeable {
    val input: InputStream
    val output: OutputStream

    /** How long the next read may take before it fails. */
    fun limit(ms: Int)
}

/**
 * TLS over plain streams. Android's SSLSocket needs a network socket under it,
 * and a Bluetooth connection is not one.
 */
internal class StreamTls(
    private val rawIn: InputStream, private val rawOut: OutputStream,
    private val raw: Closeable, private val engine: SSLEngine,
) : Channel {
    private var net = ByteBuffer.allocate(engine.session.packetBufferSize * 2)
    private var plain = ByteBuffer.allocate(engine.session.applicationBufferSize * 2).apply { limit(0) }
    private val writing = Any()
    private var limitMs = 0

    fun handshake() {
        engine.beginHandshake()
        while (true) {
            when (engine.handshakeStatus) {
                HandshakeStatus.NEED_WRAP -> wrap(EMPTY)
                HandshakeStatus.NEED_UNWRAP -> unwrap()
                HandshakeStatus.NEED_TASK -> tasks()
                else -> return
            }
        }
    }

    private fun tasks() {
        while (true) (engine.delegatedTask ?: return).run()
    }

    private fun wrap(data: ByteBuffer) = synchronized(writing) {
        var out = ByteBuffer.allocate(engine.session.packetBufferSize)
        do {
            val r = engine.wrap(data, out)
            when (r.status) {
                Status.OK -> {
                    rawOut.write(out.array(), 0, out.position())
                    out.clear()
                }
                Status.BUFFER_OVERFLOW -> out = ByteBuffer.allocate(out.capacity() * 2)
                else -> throw IOException("The connection was closed")
            }
        } while (data.hasRemaining())
        rawOut.flush()
    }

    /** Decrypts one record into [plain], reading more bytes only when needed. */
    private fun unwrap() {
        plain.compact()
        net.flip()
        val r = try {
            engine.unwrap(net, plain)
        } finally {
            net.compact()
            plain.flip()
        }
        when (r.status) {
            Status.BUFFER_UNDERFLOW -> {
                if (!net.hasRemaining()) net = ByteBuffer.allocate(net.capacity() * 2).put(net.apply { flip() } as ByteBuffer)
                val n = timed { rawIn.read(net.array(), net.position(), net.remaining()) }
                if (n < 0) throw EOFException("The PC closed the connection")
                net.position(net.position() + n)
            }
            Status.BUFFER_OVERFLOW -> plain = ByteBuffer.allocate(plain.capacity() * 2).put(plain).apply { flip() }
            Status.CLOSED -> throw EOFException("The PC closed the connection")
            else -> when (r.handshakeStatus) {
                // The other side may refresh keys at any time.
                HandshakeStatus.NEED_WRAP -> if (r.bytesProduced() == 0 && handshaken()) wrap(EMPTY)
                HandshakeStatus.NEED_TASK -> tasks()
                else -> Unit
            }
        }
    }

    private fun handshaken() = engine.session.isValid && engine.session.protocol != "NONE"

    /** Plain streams have no read timeout, so a late read is ended by closing the link. */
    private fun <R> timed(read: () -> R): R {
        val ms = limitMs
        if (ms <= 0) return read()
        val a = clock.schedule({ close() }, ms.toLong(), TimeUnit.MILLISECONDS)
        try {
            return read()
        } finally {
            a.cancel(false)
        }
    }

    override fun limit(ms: Int) {
        limitMs = ms
    }

    override val input = object : InputStream() {
        override fun read(): Int {
            while (!plain.hasRemaining()) unwrap()
            return plain.get().toInt() and 0xff
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            while (!plain.hasRemaining()) unwrap()
            val n = minOf(len, plain.remaining())
            plain.get(b, off, n)
            return n
        }
    }

    override val output = object : OutputStream() {
        override fun write(b: Int) = write(byteArrayOf(b.toByte()))
        override fun write(b: ByteArray, off: Int, len: Int) = wrap(ByteBuffer.wrap(b, off, len))
    }

    override fun close() {
        try {
            raw.close()
        } catch (_: IOException) {
        }
    }

    private companion object {
        val EMPTY: ByteBuffer = ByteBuffer.allocate(0)
        val clock = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "idbeam-clock").apply { isDaemon = true } }
    }
}
