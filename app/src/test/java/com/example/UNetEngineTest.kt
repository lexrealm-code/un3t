package com.example

import com.example.model.BypassPreset
import com.example.model.DohProvider
import com.example.model.DpiStrategy
import com.example.unet.engine.ChecksumUtils
import com.example.unet.engine.DpiDesyncProcessor
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class UNetEngineTest {

  @Test
  fun `dpi strategy json round trip preserves fields`() {
    val original = DpiStrategy(
      preset = BypassPreset.MULTI_DESYNC,
      tlsSniSplit = true,
      multiChunk = true,
      splitChunkBytes = 4,
      dropQuic = false,
      httpHostMix = true,
      dohProvider = DohProvider.QUAD9
    )
    val decoded = DpiStrategy.fromJson(original.toJson().toString())
    assertEquals(original, decoded)
  }

  @Test
  fun `tls sni extraction and split reassembles identically`() {
    val clientHello = buildSampleClientHello("example.org")
    val sni = DpiDesyncProcessor.extractSniHostname(clientHello, clientHello.size)
    assertEquals("example.org", sni)

    val strategy = DpiStrategy(
      preset = BypassPreset.TLS_SNI_SPLIT,
      tlsSniSplit = true,
      multiChunk = false
    )
    val segments = DpiDesyncProcessor.planOutboundSegments(clientHello, clientHello.size, strategy)
    assertEquals(2, segments.size)

    val reassembled = segments[0] + segments[1]
    assertArrayEquals(clientHello, reassembled)
  }

  @Test
  fun `multi chunk desync fragments payload into smaller chunks`() {
    val clientHello = buildSampleClientHello("api.github.com")
    val strategy = DpiStrategy(
      preset = BypassPreset.MULTI_DESYNC,
      tlsSniSplit = true,
      multiChunk = true,
      splitChunkBytes = 2
    )
    val segments = DpiDesyncProcessor.planOutboundSegments(clientHello, clientHello.size, strategy)
    assertTrue(segments.size > 3)
    val reassembled = segments.reduce { acc, bytes -> acc + bytes }
    assertArrayEquals(clientHello, reassembled)
  }

  @Test
  fun `http host mix transforms host header and splits`() {
    val req = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
      .toByteArray(Charsets.US_ASCII)
    val strategy = DpiStrategy(httpHostMix = true)
    val segments = DpiDesyncProcessor.planOutboundSegments(req, req.size, strategy)
    assertEquals(2, segments.size)
    val reassembled = String(segments[0] + segments[1], Charsets.US_ASCII)
    assertTrue(reassembled.contains("hOsT: example.com"))
  }

  @Test
  fun `ipv4 udp packet builder produces valid ip header checksum`() {
    val srcIp = byteArrayOf(10, 8, 0, 1)
    val dstIp = byteArrayOf(10, 8, 0, 2)
    val pkt = ChecksumUtils.buildIpv4UdpPacket(
      srcIp = srcIp,
      srcPort = 53,
      dstIp = dstIp,
      dstPort = 54321,
      payload = byteArrayOf(1, 2, 3, 4)
    )
    assertEquals(20 + 8 + 4, pkt.size)
    // Recomputing IPv4 checksum over valid header including checksum field must yield 0
    var sum = 0
    for (i in 0 until 20 step 2) {
      sum += ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
    }
    while ((sum ushr 16) != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
    assertEquals(0xFFFF, sum)
  }

  private fun buildSampleClientHello(hostname: String): ByteArray {
    val hostBytes = hostname.toByteArray(Charsets.US_ASCII)
    val sniListLen = 1 + 2 + hostBytes.size
    val sniExtDataLen = 2 + sniListLen
    val extTotalLen = 4 + sniExtDataLen
    val bodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extTotalLen
    val out = mutableListOf<Byte>()

    // TLS Record Header (5 bytes)
    out.add(0x16.toByte())
    out.add(0x03.toByte())
    out.add(0x01.toByte())
    val recLen = 4 + bodyLen
    out.add(((recLen ushr 8) and 0xFF).toByte())
    out.add((recLen and 0xFF).toByte())

    // Handshake Header (4 bytes)
    out.add(0x01.toByte())
    out.add(0x00.toByte())
    out.add(((bodyLen ushr 8) and 0xFF).toByte())
    out.add((bodyLen and 0xFF).toByte())

    // Client Version TLS 1.2 + 32 bytes Random
    out.add(0x03.toByte())
    out.add(0x03.toByte())
    repeat(32) { out.add(0xAA.toByte()) }

    // Session ID len = 0
    out.add(0x00.toByte())

    // Cipher Suites len = 2 (1 suite)
    out.add(0x00.toByte())
    out.add(0x02.toByte())
    out.add(0x13.toByte())
    out.add(0x01.toByte())

    // Compression methods len = 1 (null)
    out.add(0x01.toByte())
    out.add(0x00.toByte())

    // Extensions total length
    out.add(((extTotalLen ushr 8) and 0xFF).toByte())
    out.add((extTotalLen and 0xFF).toByte())

    // SNI extension (0x0000)
    out.add(0x00.toByte())
    out.add(0x00.toByte())
    out.add(((sniExtDataLen ushr 8) and 0xFF).toByte())
    out.add((sniExtDataLen and 0xFF).toByte())
    out.add(((sniListLen ushr 8) and 0xFF).toByte())
    out.add((sniListLen and 0xFF).toByte())
    out.add(0x00.toByte()) // host_name
    out.add(((hostBytes.size ushr 8) and 0xFF).toByte())
    out.add((hostBytes.size and 0xFF).toByte())
    hostBytes.forEach { out.add(it) }

    assertNotNull(out)
    return out.toByteArray()
  }
}
