package com.ruhulamin.shielddns

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer

data class TunDnsPacket(
    val ipVersion: Int,
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dnsPayload: ByteArray
)

data class DnsQuestion(
    val id: Int,
    val flags: Int,
    val name: String,
    val qtype: Int,
    val qclass: Int,
    val questionEndOffset: Int
) {
    val qtypeName: String
        get() = DnsCodec.typeName(qtype)
}

/**
 * Zero-dependency RFC-1035 DNS wire codec and IPv4/IPv6 UDP TUN packet framer.
 */
object DnsCodec {
    const val TYPE_A = 1
    const val TYPE_CNAME = 5
    const val TYPE_PTR = 12
    const val TYPE_MX = 15
    const val TYPE_TXT = 16
    const val TYPE_AAAA = 28
    const val TYPE_HTTPS = 65

    const val RCODE_NOERROR = 0
    const val RCODE_FORMERR = 1
    const val RCODE_SERVFAIL = 2
    const val RCODE_NXDOMAIN = 3
    const val RCODE_REFUSED = 5

    fun typeName(qtype: Int): String = when (qtype) {
        TYPE_A -> "A"
        TYPE_AAAA -> "AAAA"
        TYPE_CNAME -> "CNAME"
        TYPE_HTTPS -> "HTTPS"
        TYPE_TXT -> "TXT"
        TYPE_PTR -> "PTR"
        TYPE_MX -> "MX"
        else -> "TYPE$qtype"
    }

    fun parseType(name: String): Int = when (name.trim().uppercase()) {
        "A" -> TYPE_A
        "AAAA" -> TYPE_AAAA
        "CNAME" -> TYPE_CNAME
        "HTTPS" -> TYPE_HTTPS
        "TXT" -> TYPE_TXT
        "PTR" -> TYPE_PTR
        "MX" -> TYPE_MX
        else -> TYPE_A
    }

    fun normalizeDomain(raw: String): String {
        return raw.trim().trimEnd('.').lowercase()
    }

    /**
     * Extracts a UDP/53 DNS query payload from a raw IPv4 or IPv6 TUN packet.
     */
    fun extractUdpDnsPacket(buf: ByteArray, length: Int): TunDnsPacket? {
        if (length < 28) return null
        val version = (buf[0].toInt() ushr 4) and 0x0F
        if (version == 4) {
            val ihl = (buf[0].toInt() and 0x0F) * 4
            if (ihl < 20 || length < ihl + 8) return null
            val proto = buf[9].toInt() and 0xFF
            if (proto != 17) return null // Only UDP
            val srcIp = buf.copyOfRange(12, 16)
            val dstIp = buf.copyOfRange(16, 20)
            val srcPort = u16(buf, ihl)
            val dstPort = u16(buf, ihl + 2)
            if (dstPort != 53) return null
            val udpLen = u16(buf, ihl + 4)
            val payloadStart = ihl + 8
            val payloadLen = minOf(length - payloadStart, udpLen - 8)
            if (payloadLen < 12) return null
            val dns = buf.copyOfRange(payloadStart, payloadStart + payloadLen)
            return TunDnsPacket(4, srcIp, dstIp, srcPort, dstPort, dns)
        } else if (version == 6) {
            if (length < 48) return null
            val nextHeader = buf[6].toInt() and 0xFF
            if (nextHeader != 17) return null
            val srcIp = buf.copyOfRange(8, 24)
            val dstIp = buf.copyOfRange(24, 40)
            val srcPort = u16(buf, 40)
            val dstPort = u16(buf, 42)
            if (dstPort != 53) return null
            val udpLen = u16(buf, 44)
            val payloadStart = 48
            val payloadLen = minOf(length - payloadStart, udpLen - 8)
            if (payloadLen < 12) return null
            val dns = buf.copyOfRange(payloadStart, payloadStart + payloadLen)
            return TunDnsPacket(6, srcIp, dstIp, srcPort, dstPort, dns)
        }
        return null
    }

    /**
     * Wraps a DNS wire response into a valid checksummed IPv4 or IPv6 UDP packet swapping src and dst.
     */
    fun wrapDnsInIpUdpReply(req: TunDnsPacket, dnsReply: ByteArray): ByteArray {
        val udpLen = 8 + dnsReply.size
        if (req.ipVersion == 4) {
            val totalLen = 20 + udpLen
            val pkt = ByteArray(totalLen)
            pkt[0] = 0x45.toByte() // IPv4, IHL=5 (20 bytes)
            pkt[1] = 0x00
            putU16(pkt, 2, totalLen)
            putU16(pkt, 4, 0)
            putU16(pkt, 6, 0x4000) // Don't Fragment
            pkt[8] = 64 // TTL
            pkt[9] = 17 // UDP
            // Checksum at [10..11] computed below
            System.arraycopy(req.dstIp, 0, pkt, 12, 4)
            System.arraycopy(req.srcIp, 0, pkt, 16, 4)
            val ipChecksum = ipv4HeaderChecksum(pkt, 20)
            putU16(pkt, 10, ipChecksum)

            // UDP header (IPv4 UDP checksum 0 is valid per RFC 768)
            putU16(pkt, 20, req.dstPort)
            putU16(pkt, 22, req.srcPort)
            putU16(pkt, 24, udpLen)
            putU16(pkt, 26, 0)
            System.arraycopy(dnsReply, 0, pkt, 28, dnsReply.size)
            return pkt
        } else {
            val totalLen = 40 + udpLen
            val pkt = ByteArray(totalLen)
            pkt[0] = 0x60.toByte() // IPv6
            putU16(pkt, 4, udpLen)
            pkt[6] = 17 // Next Header = UDP
            pkt[7] = 64 // Hop Limit
            System.arraycopy(req.dstIp, 0, pkt, 8, 16)
            System.arraycopy(req.srcIp, 0, pkt, 24, 16)

            putU16(pkt, 40, req.dstPort)
            putU16(pkt, 42, req.srcPort)
            putU16(pkt, 44, udpLen)
            putU16(pkt, 46, 0)
            System.arraycopy(dnsReply, 0, pkt, 48, dnsReply.size)
            val csum = ipv6UdpChecksum(req.dstIp, req.srcIp, pkt, 40, udpLen)
            putU16(pkt, 46, csum)
            return pkt
        }
    }

    fun parseDnsQuery(wire: ByteArray): DnsQuestion? {
        if (wire.size < 12) return null
        val id = u16(wire, 0)
        val flags = u16(wire, 2)
        val qdCount = u16(wire, 4)
        if (qdCount < 1) return null
        val (name, nextOff) = readDomainName(wire, 12) ?: return null
        if (nextOff + 4 > wire.size) return null
        val qtype = u16(wire, nextOff)
        val qclass = u16(wire, nextOff + 2)
        return DnsQuestion(
            id = id,
            flags = flags,
            name = normalizeDomain(name),
            qtype = qtype,
            qclass = qclass,
            questionEndOffset = nextOff + 4
        )
    }

    fun buildQuery(id: Int, domain: String, qtype: Int = TYPE_A): ByteArray {
        val out = ByteArrayOutputStream(64)
        writeU16(out, id and 0xFFFF)
        writeU16(out, 0x0100) // RD=1
        writeU16(out, 1)      // QDCOUNT=1
        writeU16(out, 0)
        writeU16(out, 0)
        writeU16(out, 0)
        writeDomainName(out, domain)
        writeU16(out, qtype)
        writeU16(out, 1)      // IN
        return out.toByteArray()
    }

    fun rewriteTransactionId(wire: ByteArray, newId: Int): ByteArray {
        if (wire.size < 2) return wire
        val copy = wire.copyOf()
        putU16(copy, 0, newId and 0xFFFF)
        return copy
    }

    fun extractRCode(wire: ByteArray): Int {
        if (wire.size < 4) return RCODE_SERVFAIL
        return u16(wire, 2) and 0x000F
    }

    fun rcodeName(rcode: Int): String = when (rcode) {
        RCODE_NOERROR -> "NOERROR"
        RCODE_FORMERR -> "FORMERR"
        RCODE_SERVFAIL -> "SERVFAIL"
        RCODE_NXDOMAIN -> "NXDOMAIN"
        RCODE_REFUSED -> "REFUSED"
        else -> "RCODE$rcode"
    }

    /**
     * Decodes human-readable answer strings (IPv4, IPv6, CNAME) from a DNS wire response.
     */
    fun extractAnswersSummary(wire: ByteArray): List<String> {
        if (wire.size < 12) return emptyList()
        val qdCount = u16(wire, 4)
        val anCount = u16(wire, 6)
        if (anCount == 0) return emptyList()
        var off = 12
        for (i in 0 until qdCount) {
            val (_, nextOff) = readDomainName(wire, off) ?: return emptyList()
            if (nextOff + 4 > wire.size) return emptyList()
            off = nextOff + 4
        }
        val answers = mutableListOf<String>()
        for (i in 0 until minOf(anCount, 16)) {
            val (_, nameEnd) = readDomainName(wire, off) ?: break
            if (nameEnd + 10 > wire.size) break
            val rrType = u16(wire, nameEnd)
            val rdLen = u16(wire, nameEnd + 8)
            val rdataOff = nameEnd + 10
            if (rdataOff + rdLen > wire.size) break
            when (rrType) {
                TYPE_A -> if (rdLen == 4) {
                    val ip = "${wire[rdataOff].toInt() and 0xFF}.${wire[rdataOff + 1].toInt() and 0xFF}.${wire[rdataOff + 2].toInt() and 0xFF}.${wire[rdataOff + 3].toInt() and 0xFF}"
                    answers.add(ip)
                }
                TYPE_AAAA -> if (rdLen == 16) {
                    val groups = (0 until 16 step 2).joinToString(":") { idx ->
                        u16(wire, rdataOff + idx).toString(16)
                    }
                    answers.add(groups)
                }
                TYPE_CNAME -> {
                    val (cname, _) = readDomainName(wire, rdataOff) ?: (null to 0)
                    if (!cname.isNullOrEmpty()) answers.add(cname)
                }
            }
            off = rdataOff + rdLen
        }
        return answers
    }

    fun isPrivateOrLoopbackIpv4(ip: String): Boolean {
        val parts = ip.split(".")
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        if (a == 0) return false // 0.0.0.0 null-ip sinkhole is intentional, not upstream rebinding
        return a == 127 || a == 10 || (a == 192 && b == 168) || (a == 172 && b in 16..31) || (a == 169 && b == 254)
    }

    fun buildEmptyNoDataResponse(queryWire: ByteArray, q: DnsQuestion): ByteArray {
        return buildHeaderAndQuestion(queryWire, q, RCODE_NOERROR, anCount = 0).toByteArray()
    }

    fun buildServFailResponse(queryWire: ByteArray, q: DnsQuestion): ByteArray {
        return buildHeaderAndQuestion(queryWire, q, RCODE_SERVFAIL, anCount = 0).toByteArray()
    }

    fun buildBlockResponse(queryWire: ByteArray, q: DnsQuestion, blockMode: String): ByteArray {
        return when (blockMode) {
            "nxdomain" -> buildHeaderAndQuestion(queryWire, q, RCODE_NXDOMAIN, anCount = 0).toByteArray()
            "refused" -> buildHeaderAndQuestion(queryWire, q, RCODE_REFUSED, anCount = 0).toByteArray()
            "block_page", "block-page" -> {
                when (q.qtype) {
                    TYPE_A -> buildIpAnswerResponse(queryWire, q, byteArrayOf(127, 0, 0, 1), TYPE_A)
                    TYPE_AAAA -> {
                        val lo6 = ByteArray(16); lo6[15] = 1
                        buildIpAnswerResponse(queryWire, q, lo6, TYPE_AAAA)
                    }
                    else -> buildHeaderAndQuestion(queryWire, q, RCODE_NOERROR, anCount = 0).toByteArray()
                }
            }
            else -> { // null_ip / null-ip (0.0.0.0 / ::)
                when (q.qtype) {
                    TYPE_A -> buildIpAnswerResponse(queryWire, q, ByteArray(4), TYPE_A)
                    TYPE_AAAA -> buildIpAnswerResponse(queryWire, q, ByteArray(16), TYPE_AAAA)
                    else -> buildHeaderAndQuestion(queryWire, q, RCODE_NOERROR, anCount = 0).toByteArray()
                }
            }
        }
    }

    fun buildSafeSearchCnameResponse(queryWire: ByteArray, q: DnsQuestion, targetDomain: String): ByteArray {
        val out = buildHeaderAndQuestion(queryWire, q, RCODE_NOERROR, anCount = 1)
        val rdata = ByteArrayOutputStream()
        writeDomainName(rdata, targetDomain)
        val rdataBytes = rdata.toByteArray()

        writeU16(out, 0xC00C) // Compression pointer to question name at offset 12
        writeU16(out, TYPE_CNAME)
        writeU16(out, 1) // IN
        writeU32(out, 300)
        writeU16(out, rdataBytes.size)
        out.write(rdataBytes)
        return out.toByteArray()
    }

    fun buildIpAnswerResponse(queryWire: ByteArray, q: DnsQuestion, ipBytes: ByteArray, rrType: Int): ByteArray {
        val out = buildHeaderAndQuestion(queryWire, q, RCODE_NOERROR, anCount = 1)
        writeU16(out, 0xC00C) // Pointer to QNAME at byte 12
        writeU16(out, rrType)
        writeU16(out, 1) // Class IN
        writeU32(out, 30) // TTL 30s
        writeU16(out, ipBytes.size)
        out.write(ipBytes)
        return out.toByteArray()
    }

    private fun buildHeaderAndQuestion(queryWire: ByteArray, q: DnsQuestion, rcode: Int, anCount: Int): ByteArrayOutputStream {
        val out = ByteArrayOutputStream(128)
        val rdBit = q.flags and 0x0100
        val respFlags = 0x8000 or 0x0080 or rdBit or (rcode and 0x0F) // QR=1, RA=1
        writeU16(out, q.id)
        writeU16(out, respFlags)
        writeU16(out, 1) // QDCOUNT
        writeU16(out, anCount)
        writeU16(out, 0)
        writeU16(out, 0)
        out.write(queryWire, 12, q.questionEndOffset - 12)
        return out
    }

    private fun readDomainName(buf: ByteArray, startOffset: Int): Pair<String, Int>? {
        val sb = StringBuilder()
        var off = startOffset
        var jumped = false
        var endOff = -1
        var hops = 0

        while (off < buf.size && hops < 32) {
            hops++
            val len = buf[off].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endOff = off + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (off + 1 >= buf.size) return null
                if (!jumped) endOff = off + 2
                val ptr = ((len and 0x3F) shl 8) or (buf[off + 1].toInt() and 0xFF)
                if (ptr >= buf.size) return null
                off = ptr
                jumped = true
                continue
            }
            if ((len and 0xC0) != 0) return null
            off++
            if (off + len > buf.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(buf, off, len, Charsets.US_ASCII))
            off += len
        }
        if (endOff < 0) return null
        return Pair(sb.toString(), endOff)
    }

    private fun writeDomainName(out: ByteArrayOutputStream, domain: String) {
        val clean = normalizeDomain(domain)
        if (clean.isEmpty()) {
            out.write(0)
            return
        }
        for (label in clean.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            val l = minOf(63, bytes.size)
            out.write(l)
            out.write(bytes, 0, l)
        }
        out.write(0)
    }

    private fun ipv4HeaderChecksum(hdr: ByteArray, len: Int): Int {
        var sum = 0
        var i = 0
        while (i < len) {
            if (i != 10) sum += u16(hdr, i)
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    private fun ipv6UdpChecksum(srcIp: ByteArray, dstIp: ByteArray, pkt: ByteArray, udpOff: Int, udpLen: Int): Int {
        var sum = 0
        for (i in 0 until 16 step 2) sum += u16(srcIp, i)
        for (i in 0 until 16 step 2) sum += u16(dstIp, i)
        sum += (udpLen ushr 16) and 0xFFFF
        sum += udpLen and 0xFFFF
        sum += 17 // Next Header UDP
        var i = 0
        while (i + 1 < udpLen) {
            if (i != 6) sum += u16(pkt, udpOff + i)
            i += 2
        }
        if (i < udpLen) {
            sum += (pkt[udpOff + i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val res = sum.inv() and 0xFFFF
        return if (res == 0) 0xFFFF else res
    }

    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun putU16(b: ByteArray, off: Int, v: Int) {
        b[off] = ((v ushr 8) and 0xFF).toByte()
        b[off + 1] = (v and 0xFF).toByte()
    }

    private fun writeU16(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 8) and 0xFF)
        out.write(v and 0xFF)
    }

    private fun writeU32(out: ByteArrayOutputStream, v: Long) {
        val bb = ByteBuffer.allocate(4).putInt(v.toInt())
        out.write(bb.array())
    }
}
