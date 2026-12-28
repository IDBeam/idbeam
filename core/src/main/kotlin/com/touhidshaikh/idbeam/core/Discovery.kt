// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Touhid Shaikh

package com.touhidshaikh.idbeam.core

import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.SocketTimeoutException

class FoundHost(val name: String, val fp: String, val address: String, val port: Int)

/**
 * Finds PCs on the local network. Replies are only hints about where to
 * connect; the pinned certificate or the pairing code decides who to trust.
 */
object Discovery {
    fun find(waitMs: Int = 2_000): List<FoundHost> {
        val found = LinkedHashMap<String, FoundHost>()
        DatagramSocket().use { s ->
            s.broadcast = true
            val msg = Protocol.DISCOVER.toByteArray()
            for (a in broadcastAddresses()) {
                runCatching { s.send(DatagramPacket(msg, msg.size, a, Protocol.PORT)) }
            }
            val end = System.nanoTime() + waitMs * 1_000_000L
            val buf = ByteArray(1024)
            while (true) {
                val left = ((end - System.nanoTime()) / 1_000_000).toInt()
                if (left <= 0 || found.size >= 20) break
                s.soTimeout = left
                val p = DatagramPacket(buf, buf.size)
                try {
                    s.receive(p)
                } catch (_: SocketTimeoutException) {
                    break
                }
                runCatching {
                    val j = JSONObject(String(p.data, 0, p.length, Charsets.UTF_8))
                    val port = j.getInt("port")
                    require(port in 1..65535)
                    val h = FoundHost(j.getString("name").take(40), j.getString("fp"), p.address.hostAddress!!, port)
                    found[h.fp + h.address] = h
                }
            }
        }
        return found.values.toList()
    }

    internal fun broadcastAddresses(): Set<InetAddress> {
        val out = linkedSetOf(InetAddress.getByName("255.255.255.255"))
        for (n in NetworkInterface.getNetworkInterfaces()) {
            if (!n.isUp || n.isLoopback) continue
            n.interfaceAddresses.mapNotNullTo(out) { it.broadcast }
        }
        return out
    }
}
