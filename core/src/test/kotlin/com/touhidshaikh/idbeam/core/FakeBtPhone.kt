// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Touhid Shaikh

package com.touhidshaikh.idbeam.core

import java.io.File
import java.net.Socket
import kotlin.concurrent.thread

/** A phone without a network: everything goes through a (simulated) Bluetooth stream. */
fun main(args: Array<String>) {
    val port = args[0].toInt()
    val codeFile = File(args[1])
    val approve = newKey()
    val transport = newKey()
    val ssh = newKey()
    fun open(fp: String?) = Socket("127.0.0.1", port).let { HostLink.over(it.getInputStream(), it.getOutputStream(), it, fp) }

    val p = open(null).use { l ->
        l.pair("BT phone", approve.pub(), transport.pub(), ssh.pub()) { codeFile.writeText(it) }
    }
    println("PAIRED ${p.user}")
    println(if (runCatching { open("00".repeat(32)) }.isFailure) "PIN_OK" else "FAIL wrong pin accepted")

    fun listen(name: String, presence: Boolean): HostLink {
        val l = open(p.hostFp)
        l.authenticate(p.deviceId, transport::sign, presence)
        println("$name READY")
        thread(isDaemon = true) {
            try {
                while (true) {
                    val m = l.receive(120_000)
                    when (m.optString("t")) {
                        "ping" -> l.pong()
                        "state" -> println("$name STATE " + PcState.read(m.optJSONObject("state")!!).let { "${it.describe(true)} bt=${it.bt} walk=${it.walk}" })
                        "request" -> {
                            val r = ApprovalRequest.parse(m.getString("payload"), p.hostFp)
                            println("$name REQUEST ${r.command.length}")
                            l.seen(r.id)
                            l.respond(r.id, "approve", "", "phone", Protocol.b64(approve.sign(Protocol.approveMessage("approve", "", r.payload))))
                        }
                    }
                }
            } catch (e: Exception) {
                println("$name CLOSED")
            }
        }
        return l
    }

    val links = HashMap<String, HostLink>()
    for (line in generateSequence(::readLine)) {
        val (verb, name) = line.split(" ")
        when (verb) {
            "main" -> links[name] = listen(name, false)
            "presence" -> links[name] = listen(name, true)
            "drop" -> links.remove(name)?.close()
            "timeout" -> { // a silent PC must not block a read forever
                val t = System.nanoTime()
                val l = open(p.hostFp)
                println(if (runCatching { l.receive(700) }.isFailure && System.nanoTime() - t < 3_000_000_000) "TIMEOUT_OK" else "FAIL timeout")
            }
            "unlock" -> links[name]?.action("unlock")
        }
    }
}
