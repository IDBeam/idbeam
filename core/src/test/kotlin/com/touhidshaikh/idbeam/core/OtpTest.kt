// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Touhid Shaikh

package com.touhidshaikh.idbeam.core

import java.net.URLEncoder
import java.util.Base64

/** Checks the authenticator against published values. Exits with 1 on a failure. */
fun main() {
    var bad = 0
    fun check(name: String, ok: Boolean) {
        println((if (ok) "PASS " else "FAIL ") + name)
        if (!ok) bad++
    }
    fun fails(f: () -> Unit) = runCatching(f).isFailure

    // RFC 6238, appendix B
    val s = "1234567890"
    val keys = mapOf("SHA1" to s.repeat(2), "SHA256" to (s.repeat(3) + "12"), "SHA512" to (s.repeat(6) + "1234"))
    val rfc = listOf(
        Triple(59L, "SHA1", "94287082"), Triple(59L, "SHA256", "46119246"), Triple(59L, "SHA512", "90693936"),
        Triple(1111111109L, "SHA1", "07081804"), Triple(1111111109L, "SHA256", "68084774"), Triple(1111111109L, "SHA512", "25091201"),
        Triple(20000000000L, "SHA1", "65353130"), Triple(20000000000L, "SHA256", "77737706"), Triple(20000000000L, "SHA512", "47863826"),
    )
    check("RFC 6238 values", rfc.all { (t, a, code) -> OtpAccount("", "", keys[a]!!.toByteArray(), a, 8).code(t) == code })
    // RFC 4226, appendix D
    val hotp = listOf("755224", "287082", "359152", "969429", "338314")
    var h = OtpAccount("", "", s.repeat(2).toByteArray(), counter = 0)
    check("RFC 4226 values", hotp.all { c -> (h.code(0) == c).also { h = h.next() } })

    val u = OtpAccount.parse("otpauth://totp/ACME%20Co:john@example.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30").single()
    check("QR code link", u.issuer == "ACME Co" && u.name == "john@example.com" && u.secret.size == 20 && u.counter == null)
    check("plus sign in a name", OtpAccount.parse("otpauth://totp/me+x@a.b?secret=GEZDGNBV").single().name == "me+x@a.b")
    check("typed secret", OtpAccount.manual("", "x", "gezd gnbv-gy3t qojq").secret.contentEquals("1234567890".toByteArray()))
    check("bad input refused", fails { OtpAccount.parse("https://example.com") } && fails { OtpAccount.manual("", "", "0189") } &&
        fails { OtpAccount.parse("otpauth://totp/x?secret=GEZDGNBV&digits=40") } && fails { OtpAccount.parse("otpauth://hotp/x?secret=GEZDGNBV") })

    fun pb(id: Int, b: ByteArray) = byteArrayOf((id shl 3 or 2).toByte(), b.size.toByte()) + b
    fun pb(id: Int, n: Int) = byteArrayOf((id shl 3).toByte(), n.toByte())
    val one = pb(1, "12345678901234567890".toByteArray()) + pb(2, "GitHub:me".toByteArray()) + pb(3, "GitHub".toByteArray()) + pb(4, 1) + pb(5, 1) + pb(6, 2)
    val two = pb(1, "abcdefghij".toByteArray()) + pb(2, "bank".toByteArray()) + pb(4, 2) + pb(5, 2) + pb(6, 1) + pb(7, 5)
    val g = "otpauth-migration://offline?data=" + URLEncoder.encode(Base64.getEncoder().encodeToString(pb(1, one) + pb(1, two) + pb(2, 1)), "UTF-8")
    val l = OtpAccount.parse(g)
    check("Google Authenticator export", l.size == 2 && l[0].label == "GitHub (me)" && l[0].code(59) == "287082" &&
        l[1].counter == 5L && l[1].digits == 8 && l[1].algorithm == "SHA256")

    val file = OtpBackup.seal(l, "correct horse battery".toCharArray())
    val back = OtpBackup.open(file, "correct horse battery".toCharArray())
    check("backup round trip", back.size == 2 && back[0].sameAs(l[0]) && back[1].counter == 5L)
    check("backup hides everything", !file.contains("GitHub") && !file.contains("bank"))
    check("wrong password refused", fails { OtpBackup.open(file, "wrong password!".toCharArray()) })
    check("short password refused", fails { OtpBackup.seal(l, "short".toCharArray()) })
    check("altered backup refused", fails { OtpBackup.open(file.replace("\"data\":\"", "\"data\":\"AAAA"), "correct horse battery".toCharArray()) })
    check("wake packet", WakeOnLan.packet("01:02:03:04:05:06")!!.let { it.size == 102 && it[0].toInt() == -1 && it[101].toInt() == 6 } && WakeOnLan.packet("nonsense") == null)
    if (bad > 0) kotlin.system.exitProcess(1)
}
