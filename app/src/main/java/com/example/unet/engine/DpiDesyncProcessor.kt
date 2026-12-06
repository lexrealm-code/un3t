package com.example.unet.engine

import com.example.model.DpiStrategy

object DpiDesyncProcessor {

  /**
   * Locates the byte offset of the Server Name (SNI) payload inside a TLS ClientHello packet.
   * Returns null if the buffer is not a TLS ClientHello or SNI is not present.
   */
  fun findTlsSniOffset(data: ByteArray, length: Int = data.size): Int? {
    if (length < 44) return null
    // TLS Record: ContentType = 0x16 (Handshake), Version = 0x03 0x00..0x04
    if ((data[0].toInt() and 0xFF) != 0x16) return null
    if ((data[1].toInt() and 0xFF) != 0x03) return null
    // Handshake Type = 0x01 (ClientHello)
    if ((data[5].toInt() and 0xFF) != 0x01) return null

    var pos = 5 + 4 + 2 + 32 // Record(5) + HandshakeHdr(4) + Version(2) + Random(32)
    if (pos >= length) return null

    // Session ID
    val sessionIdLen = data[pos].toInt() and 0xFF
    pos += 1 + sessionIdLen
    if (pos + 2 > length) return null

    // Cipher Suites
    val cipherLen = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
    pos += 2 + cipherLen
    if (pos + 1 > length) return null

    // Compression Methods
    val compLen = data[pos].toInt() and 0xFF
    pos += 1 + compLen
    if (pos + 2 > length) return null

    // Extensions total length
    val extTotalLen = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
    pos += 2
    val extEnd = minOf(length, pos + extTotalLen)

    while (pos + 4 <= extEnd) {
      val extType = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
      val extLen = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
      pos += 4
      if (extType == 0x0000) {
        // SNI extension: listLen(2) + nameType(1) + nameLen(2) + hostname
        val hostOffset = pos + 5
        return if (hostOffset < extEnd) hostOffset else pos
      }
      pos += extLen
    }
    return null
  }

  /**
   * Extracts SNI hostname string for diagnostics/logging if available.
   */
  fun extractSniHostname(data: ByteArray, length: Int = data.size): String? {
    val hostStart = findTlsSniOffset(data, length) ?: return null
    if (hostStart < 2 || hostStart >= length) return null
    val nameLen = ((data[hostStart - 2].toInt() and 0xFF) shl 8) or (data[hostStart - 1].toInt() and 0xFF)
    if (nameLen <= 0 || hostStart + nameLen > length) return null
    return String(data, hostStart, nameLen, Charsets.US_ASCII)
  }

  /**
   * Applies DPI-bypass segmentation and/or HTTP Host mixing to an initial outbound TCP payload.
   */
  fun planOutboundSegments(
    payload: ByteArray,
    length: Int,
    strategy: DpiStrategy
  ): List<ByteArray> {
    if (length <= 1) return listOf(payload.copyOf(length))
    val working = payload.copyOf(length)

    // 1. Check HTTP cleartext request
    if (isHttpRequest(working) && strategy.httpHostMix) {
      applyHttpHostCaseMix(working)
      val hostIdx = indexOfAscii(working, "hOsT:")
      if (hostIdx > 0 && hostIdx + 6 < working.size) {
        val splitPoint = hostIdx + 6
        return listOf(
          working.copyOfRange(0, splitPoint),
          working.copyOfRange(splitPoint, working.size)
        )
      }
    }

    // 2. TLS ClientHello SNI Split / Multi-Chunk Desync
    val isTlsHello = (working[0].toInt() and 0xFF) == 0x16 && (working[5].toInt() and 0xFF) == 0x01
    if (isTlsHello && (strategy.tlsSniSplit || strategy.multiChunk)) {
      val sniOffset = findTlsSniOffset(working, working.size)
      val chunk = strategy.splitChunkBytes.coerceIn(1, 32)
      val segments = mutableListOf<ByteArray>()

      if (strategy.multiChunk) {
        val targetSplit = minOf(working.size - 1, (sniOffset ?: 16) + 4)
        var cursor = 0
        while (cursor < targetSplit) {
          val next = minOf(cursor + chunk, targetSplit)
          segments.add(working.copyOfRange(cursor, next))
          cursor = next
        }
        if (cursor < working.size) {
          segments.add(working.copyOfRange(cursor, working.size))
        }
        return segments
      } else if (strategy.tlsSniSplit) {
        val splitPoint = if (sniOffset != null && sniOffset + 2 < working.size) {
          sniOffset + 2
        } else {
          minOf(chunk, working.size - 1)
        }
        segments.add(working.copyOfRange(0, splitPoint))
        segments.add(working.copyOfRange(splitPoint, working.size))
        return segments
      }
    }

    return listOf(working)
  }

  private fun isHttpRequest(buf: ByteArray): Boolean {
    if (buf.size < 8) return false
    val prefix = String(buf, 0, minOf(8, buf.size), Charsets.US_ASCII)
    return prefix.startsWith("GET ") ||
      prefix.startsWith("POST ") ||
      prefix.startsWith("HEAD ") ||
      prefix.startsWith("PUT ") ||
      prefix.startsWith("CONNECT ") ||
      prefix.startsWith("OPTIONS ")
  }

  private fun applyHttpHostCaseMix(buf: ByteArray) {
    val target = "Host:".toByteArray(Charsets.US_ASCII)
    val replacement = "hOsT:".toByteArray(Charsets.US_ASCII)
    val idx = indexOfBytes(buf, target)
    if (idx >= 0) {
      System.arraycopy(replacement, 0, buf, idx, replacement.size)
    }
  }

  private fun indexOfAscii(buf: ByteArray, needle: String): Int =
    indexOfBytes(buf, needle.toByteArray(Charsets.US_ASCII))

  private fun indexOfBytes(haystack: ByteArray, needle: ByteArray): Int {
    if (needle.isEmpty() || haystack.size < needle.size) return -1
    outer@ for (i in 0..(haystack.size - needle.size)) {
      for (j in needle.indices) {
        if (haystack[i + j] != needle[j]) continue@outer
      }
      return i
    }
    return -1
  }
}
