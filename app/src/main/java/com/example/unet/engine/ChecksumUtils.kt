package com.example.unet.engine

import java.nio.ByteBuffer

object ChecksumUtils {

  fun ipv4HeaderChecksum(buf: ByteArray, offset: Int = 0, ihlBytes: Int): Int {
    var sum = 0
    var i = offset
    val end = offset + ihlBytes
    while (i < end) {
      if (i == offset + 10) {
        i += 2
        continue
      }
      val hi = buf[i].toInt() and 0xFF
      val lo = if (i + 1 < end) buf[i + 1].toInt() and 0xFF else 0
      sum += (hi shl 8) or lo
      i += 2
    }
    while ((sum ushr 16) != 0) {
      sum = (sum and 0xFFFF) + (sum ushr 16)
    }
    return sum.inv() and 0xFFFF
  }

  fun transportChecksum(
    srcIp: ByteArray,
    dstIp: ByteArray,
    protocol: Int,
    segment: ByteArray,
    segOffset: Int,
    segLength: Int,
    checksumFieldOffset: Int
  ): Int {
    var sum = 0
    // Pseudo-header: srcIp (4) + dstIp (4) + zero/proto (2) + length (2)
    sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
    sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
    sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
    sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
    sum += protocol and 0xFF
    sum += segLength and 0xFFFF

    var i = 0
    while (i < segLength) {
      if (i == checksumFieldOffset) {
        i += 2
        continue
      }
      val hi = segment[segOffset + i].toInt() and 0xFF
      val lo = if (i + 1 < segLength) segment[segOffset + i + 1].toInt() and 0xFF else 0
      sum += (hi shl 8) or lo
      i += 2
    }
    while ((sum ushr 16) != 0) {
      sum = (sum and 0xFFFF) + (sum ushr 16)
    }
    return sum.inv() and 0xFFFF
  }

  fun buildIpv4UdpPacket(
    srcIp: ByteArray,
    srcPort: Int,
    dstIp: ByteArray,
    dstPort: Int,
    payload: ByteArray,
    payloadLen: Int = payload.size
  ): ByteArray {
    val totalLen = 20 + 8 + payloadLen
    val pkt = ByteArray(totalLen)
    val bb = ByteBuffer.wrap(pkt)

    // IPv4 Header
    bb.put(0x45.toByte()) // Version 4, IHL 5
    bb.put(0x00.toByte()) // TOS
    bb.putShort(totalLen.toShort())
    bb.putShort(0) // Identification
    bb.putShort(0x4000.toShort()) // Don't Fragment
    bb.put(64.toByte()) // TTL
    bb.put(17.toByte()) // Protocol: UDP
    bb.putShort(0) // Checksum placeholder
    bb.put(srcIp, 0, 4)
    bb.put(dstIp, 0, 4)

    // UDP Header
    val udpLen = 8 + payloadLen
    bb.putShort(srcPort.toShort())
    bb.putShort(dstPort.toShort())
    bb.putShort(udpLen.toShort())
    bb.putShort(0) // UDP Checksum placeholder
    bb.put(payload, 0, payloadLen)

    val ipSum = ipv4HeaderChecksum(pkt, 0, 20)
    pkt[10] = (ipSum ushr 8).toByte()
    pkt[11] = (ipSum and 0xFF).toByte()

    val udpSum = transportChecksum(srcIp, dstIp, 17, pkt, 20, udpLen, 6)
    val finalUdpSum = if (udpSum == 0) 0xFFFF else udpSum
    pkt[26] = (finalUdpSum ushr 8).toByte()
    pkt[27] = (finalUdpSum and 0xFF).toByte()
    return pkt
  }

  fun buildIpv4TcpPacket(
    srcIp: ByteArray,
    srcPort: Int,
    dstIp: ByteArray,
    dstPort: Int,
    seqNum: Long,
    ackNum: Long,
    flags: Int,
    windowSize: Int = 65535,
    payload: ByteArray? = null,
    payloadOffset: Int = 0,
    payloadLen: Int = payload?.size ?: 0
  ): ByteArray {
    val actualLen = if (payload != null) payloadLen else 0
    val totalLen = 20 + 20 + actualLen
    val pkt = ByteArray(totalLen)
    val bb = ByteBuffer.wrap(pkt)

    // IPv4 Header
    bb.put(0x45.toByte())
    bb.put(0x00.toByte())
    bb.putShort(totalLen.toShort())
    bb.putShort(0)
    bb.putShort(0x4000.toShort())
    bb.put(64.toByte())
    bb.put(6.toByte()) // Protocol: TCP
    bb.putShort(0)
    bb.put(srcIp, 0, 4)
    bb.put(dstIp, 0, 4)

    // TCP Header (20 bytes)
    val tcpLen = 20 + actualLen
    bb.putShort(srcPort.toShort())
    bb.putShort(dstPort.toShort())
    bb.putInt((seqNum and 0xFFFFFFFFL).toInt())
    bb.putInt((ackNum and 0xFFFFFFFFL).toInt())
    bb.put(0x50.toByte()) // Data offset = 5 (20 bytes)
    bb.put((flags and 0x3F).toByte())
    bb.putShort(windowSize.coerceIn(0, 65535).toShort())
    bb.putShort(0) // Checksum placeholder
    bb.putShort(0) // Urgent pointer
    if (payload != null && actualLen > 0) {
      bb.put(payload, payloadOffset, actualLen)
    }

    val ipSum = ipv4HeaderChecksum(pkt, 0, 20)
    pkt[10] = (ipSum ushr 8).toByte()
    pkt[11] = (ipSum and 0xFF).toByte()

    val tcpSum = transportChecksum(srcIp, dstIp, 6, pkt, 20, tcpLen, 16)
    pkt[36] = (tcpSum ushr 8).toByte()
    pkt[37] = (tcpSum and 0xFF).toByte()
    return pkt
  }
}
