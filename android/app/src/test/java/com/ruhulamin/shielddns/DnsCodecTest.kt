package com.ruhulamin.shielddns

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsCodecTest {

    @Test
    fun buildAndParseQueryRoundTrip() {
        val wire = DnsCodec.buildQuery(0x4321, "Ads.DoubleClick.NET.", DnsCodec.TYPE_A)
        val parsed = DnsCodec.parseDnsQuery(wire)
        assertNotNull(parsed)
        assertEquals(0x4321, parsed!!.id)
        assertEquals("ads.doubleclick.net", parsed.name)
        assertEquals(DnsCodec.TYPE_A, parsed.qtype)
        assertEquals("A", parsed.qtypeName)
    }

    @Test
    fun blockResponsesCoverAllFourStyles() {
        val qWire = DnsCodec.buildQuery(0x1111, "tracker.example.com", DnsCodec.TYPE_A)
        val q = DnsCodec.parseDnsQuery(qWire)!!

        val nullIpResp = DnsCodec.buildBlockResponse(qWire, q, "null-ip")
        assertEquals(DnsCodec.RCODE_NOERROR, DnsCodec.extractRCode(nullIpResp))
        assertEquals(listOf("0.0.0.0"), DnsCodec.extractAnswersSummary(nullIpResp))

        val blockPageResp = DnsCodec.buildBlockResponse(qWire, q, "block-page")
        assertEquals(DnsCodec.RCODE_NOERROR, DnsCodec.extractRCode(blockPageResp))
        assertEquals(listOf("127.0.0.1"), DnsCodec.extractAnswersSummary(blockPageResp))

        val nxResp = DnsCodec.buildBlockResponse(qWire, q, "nxdomain")
        assertEquals(DnsCodec.RCODE_NXDOMAIN, DnsCodec.extractRCode(nxResp))
        assertTrue(DnsCodec.extractAnswersSummary(nxResp).isEmpty())

        val refusedResp = DnsCodec.buildBlockResponse(qWire, q, "refused")
        assertEquals(DnsCodec.RCODE_REFUSED, DnsCodec.extractRCode(refusedResp))
    }

    @Test
    fun safeSearchCnameResponseDecodesTarget() {
        val qWire = DnsCodec.buildQuery(0x2222, "www.google.com", DnsCodec.TYPE_A)
        val q = DnsCodec.parseDnsQuery(qWire)!!
        val cnameResp = DnsCodec.buildSafeSearchCnameResponse(qWire, q, "forcesafesearch.google.com")
        assertEquals(DnsCodec.RCODE_NOERROR, DnsCodec.extractRCode(cnameResp))
        assertEquals(listOf("forcesafesearch.google.com"), DnsCodec.extractAnswersSummary(cnameResp))
    }

    @Test
    fun ipv4TunUdpExtractAndReplyWrapSwapsEndpoints() {
        val dnsQuery = DnsCodec.buildQuery(0x55AA, "example.com", DnsCodec.TYPE_A)
        val udpLen = 8 + dnsQuery.size
        val totalLen = 20 + udpLen
        val rawPkt = ByteArray(totalLen)
        rawPkt[0] = 0x45.toByte()
        rawPkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        rawPkt[3] = (totalLen and 0xFF).toByte()
        rawPkt[8] = 64
        rawPkt[9] = 17 // UDP
        // src 10.111.222.1 -> dst 10.111.222.2
        byteArrayOf(10, 111, 222.toByte(), 1).copyInto(rawPkt, 12)
        byteArrayOf(10, 111, 222.toByte(), 2).copyInto(rawPkt, 16)
        // srcPort 54321 -> dstPort 53
        rawPkt[20] = ((54321 ushr 8) and 0xFF).toByte()
        rawPkt[21] = (54321 and 0xFF).toByte()
        rawPkt[22] = 0
        rawPkt[23] = 53
        rawPkt[24] = ((udpLen ushr 8) and 0xFF).toByte()
        rawPkt[25] = (udpLen and 0xFF).toByte()
        dnsQuery.copyInto(rawPkt, 28)

        val extracted = DnsCodec.extractUdpDnsPacket(rawPkt, rawPkt.size)
        assertNotNull(extracted)
        assertEquals(4, extracted!!.ipVersion)
        assertEquals(54321, extracted.srcPort)
        assertEquals(53, extracted.dstPort)
        assertArrayEquals(dnsQuery, extracted.dnsPayload)

        val q = DnsCodec.parseDnsQuery(extracted.dnsPayload)!!
        val dnsReply = DnsCodec.buildIpAnswerResponse(extracted.dnsPayload, q, byteArrayOf(93, 184.toByte(), 215.toByte(), 14), DnsCodec.TYPE_A)
        val wrapped = DnsCodec.wrapDnsInIpUdpReply(extracted, dnsReply)

        // Verify swapped IPv4 addresses (10.111.222.2 -> 10.111.222.1) and ports (53 -> 54321)
        assertArrayEquals(byteArrayOf(10, 111, 222.toByte(), 2), wrapped.copyOfRange(12, 16))
        assertArrayEquals(byteArrayOf(10, 111, 222.toByte(), 1), wrapped.copyOfRange(16, 20))
        val replySrcPort = ((wrapped[20].toInt() and 0xFF) shl 8) or (wrapped[21].toInt() and 0xFF)
        val replyDstPort = ((wrapped[22].toInt() and 0xFF) shl 8) or (wrapped[23].toInt() and 0xFF)
        assertEquals(53, replySrcPort)
        assertEquals(54321, replyDstPort)
    }

    @Test
    fun ipv6TunUdpExtractAndReplyWrapComputesNonZeroChecksum() {
        val dnsQuery = DnsCodec.buildQuery(0x7788, "ipv6.example.org", DnsCodec.TYPE_AAAA)
        val udpLen = 8 + dnsQuery.size
        val rawPkt = ByteArray(40 + udpLen)
        rawPkt[0] = 0x60.toByte()
        rawPkt[4] = ((udpLen ushr 8) and 0xFF).toByte()
        rawPkt[5] = (udpLen and 0xFF).toByte()
        rawPkt[6] = 17 // Next Header UDP
        rawPkt[7] = 64
        rawPkt[23] = 1 // src ::1
        rawPkt[39] = 2 // dst ::2
        rawPkt[40] = ((49152 ushr 8) and 0xFF).toByte()
        rawPkt[41] = (49152 and 0xFF).toByte()
        rawPkt[42] = 0
        rawPkt[43] = 53
        rawPkt[44] = ((udpLen ushr 8) and 0xFF).toByte()
        rawPkt[45] = (udpLen and 0xFF).toByte()
        dnsQuery.copyInto(rawPkt, 48)

        val extracted = DnsCodec.extractUdpDnsPacket(rawPkt, rawPkt.size)
        assertNotNull(extracted)
        assertEquals(6, extracted!!.ipVersion)
        val q = DnsCodec.parseDnsQuery(extracted.dnsPayload)!!
        val dnsReply = DnsCodec.buildBlockResponse(extracted.dnsPayload, q, "null-ip")
        val wrapped = DnsCodec.wrapDnsInIpUdpReply(extracted, dnsReply)
        val udpChecksum = ((wrapped[46].toInt() and 0xFF) shl 8) or (wrapped[47].toInt() and 0xFF)
        assertTrue("IPv6 UDP checksum must be non-zero", udpChecksum != 0)
    }

    @Test
    fun privateRebindingIpDetection() {
        assertTrue(DnsCodec.isPrivateOrLoopbackIpv4("127.0.0.1"))
        assertTrue(DnsCodec.isPrivateOrLoopbackIpv4("10.0.0.5"))
        assertTrue(DnsCodec.isPrivateOrLoopbackIpv4("192.168.1.1"))
        assertTrue(DnsCodec.isPrivateOrLoopbackIpv4("172.20.0.1"))
        assertFalse("0.0.0.0 null-ip sinkhole is not upstream rebinding", DnsCodec.isPrivateOrLoopbackIpv4("0.0.0.0"))
        assertFalse(DnsCodec.isPrivateOrLoopbackIpv4("93.184.215.14"))
    }
}
