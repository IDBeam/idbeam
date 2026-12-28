// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Touhid Shaikh

package com.touhidshaikh.idbeam.core

import java.nio.ByteBuffer
import java.util.Base64

/**
 * What an SSH signature would be used for, read from the signed bytes on the
 * phone. The PC cannot describe a login as something harmless.
 */
class SshPurpose private constructor(val title: String, val serverKey: String?) {
    companion object {
        /** Throws if the bytes are anything but an SSH login or a file signature. */
        fun read(data: ByteArray): SshPurpose {
            val magic = "SSHSIG".toByteArray()
            if (data.size > magic.size && data.copyOf(magic.size).contentEquals(magic)) {
                val b = ByteBuffer.wrap(data, magic.size, data.size - magic.size)
                val namespace = printable(b.string())
                return SshPurpose(if (namespace == "git") "Sign a Git commit or tag" else "Sign a file ($namespace)", null)
            }
            val b = ByteBuffer.wrap(data)
            b.string() // session ID
            require(b.get().toInt() == 50) { "not an SSH login" }
            val user = printable(b.string())
            require(String(b.string()) == "ssh-connection") { "not an SSH login" }
            val method = String(b.string())
            require(method.startsWith("publickey")) { "not an SSH login" }
            var server: String? = null
            if (method == "publickey-hostbound-v00@openssh.com") {
                b.get()
                b.string() // algorithm
                b.string() // our public key
                server = "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(Protocol.sha256(b.string()))
            }
            return SshPurpose("Log in as $user", server)
        }

        private fun ByteBuffer.string(): ByteArray {
            require(remaining() >= 4) { "short SSH data" }
            val n = int
            require(n in 0..remaining()) { "short SSH data" }
            return ByteArray(n).also { get(it) }
        }

        private fun printable(b: ByteArray) =
            String(b).map { if (it.code in 32..126) it else '?' }.joinToString("").take(60)
    }
}
