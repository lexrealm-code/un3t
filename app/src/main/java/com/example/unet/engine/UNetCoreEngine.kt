package com.example.unet.engine

import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.example.model.DpiStrategy
import com.example.model.UNetStats
import com.example.unet.UNetLogger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

class UNetCoreEngine(
  private val vpnService: VpnService,
  private val tunFd: ParcelFileDescriptor,
  private var strategy: DpiStrategy,
  private val logger: UNetLogger,
  private val onStats: (UNetStats) -> Unit
) {

  private data class FlowKey(
    val srcIp: Int,
    val srcPort: Int,
    val dstIp: Int,
    val dstPort: Int
  )

  private inner class TcpSession(
    val key: FlowKey,
    val srcIpBytes: ByteArray,
    val dstIpBytes: ByteArray,
    clientInitSeq: Long
  ) {
    @Volatile var channel: SocketChannel? = null
    @Volatile var serverSeq: Long = Random.nextLong(10_000L, 900_000_000L)
    @Volatile var clientAckExpected: Long = (clientInitSeq + 1L) and 0xFFFFFFFFL
    @Volatile var firstPayloadSent: Boolean = false
    @Volatile var closed: Boolean = false
    var readerJob: Job? = null

    fun close(sendRst: Boolean = false) {
      if (closed) return
      closed = true
      readerJob?.cancel()
      if (sendRst) {
        val rst = ChecksumUtils.buildIpv4TcpPacket(
          srcIp = dstIpBytes,
          srcPort = key.dstPort,
          dstIp = srcIpBytes,
          dstPort = key.srcPort,
          seqNum = serverSeq,
          ackNum = clientAckExpected,
          flags = FLAG_RST or FLAG_ACK
        )
        writeToTun(rst)
      }
      runCatching { channel?.close() }
      tcpSessions.remove(key)
    }
  }

  private inner class UdpRelay(
    val key: FlowKey,
    val srcIpBytes: ByteArray,
    val dstIpBytes: ByteArray,
    val channel: DatagramChannel
  ) {
    @Volatile var lastActiveMs: Long = System.currentTimeMillis()
    var readerJob: Job? = null

    fun close() {
      readerJob?.cancel()
      runCatching { channel.close() }
      udpRelays.remove(key)
    }
  }

  private val running = AtomicBoolean(false)
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val dohResolver = DohResolver(vpnService)

  private val tunInput = FileInputStream(tunFd.fileDescriptor)
  private val tunOutput = FileOutputStream(tunFd.fileDescriptor)
  private val writeLock = Any()

  private val tcpSessions = ConcurrentHashMap<FlowKey, TcpSession>()
  private val udpRelays = ConcurrentHashMap<FlowKey, UdpRelay>()

  private val rxBytes = AtomicLong(0)
  private val txBytes = AtomicLong(0)
  private val splitPackets = AtomicLong(0)
  private val dnsQueries = AtomicLong(0)
  private var startedAtMs = 0L

  fun updateStrategy(newStrategy: DpiStrategy) {
    strategy = newStrategy
    logger.log("Strategy updated: ${newStrategy.preset.name} (TLS=${newStrategy.tlsSniSplit}, DoH=${newStrategy.dohProvider.name})")
  }

  fun start() {
    if (!running.compareAndSet(false, true)) return
    startedAtMs = System.currentTimeMillis()
    logger.log("Engine active")

    // Stats ticker
    scope.launch {
      while (isActive && running.get()) {
        val uptime = ((System.currentTimeMillis() - startedAtMs) / 1000L).coerceAtLeast(0L)
        onStats(
          UNetStats(
            rxBytes = rxBytes.get(),
            txBytes = txBytes.get(),
            splitPackets = splitPackets.get(),
            dnsQueries = dnsQueries.get(),
            uptimeSec = uptime
          )
        )
        // Reap idle UDP relays (>45s)
        val now = System.currentTimeMillis()
        udpRelays.values.forEach { relay ->
          if (now - relay.lastActiveMs > 45_000L) relay.close()
        }
        delay(1000L)
      }
    }

    // TUN read loop
    scope.launch {
      val packetBuf = ByteArray(32768)
      while (isActive && running.get()) {
        val len = try {
          tunInput.read(packetBuf)
        } catch (_: Exception) {
          break
        }
        if (len <= 0) {
          delay(2L)
          continue
        }
        if (len < 20) continue
        val version = (packetBuf[0].toInt() ushr 4) and 0x0F
        if (version != 4) continue

        val ihl = (packetBuf[0].toInt() and 0x0F) * 4
        if (ihl < 20 || len < ihl) continue
        val totalLen = ((packetBuf[2].toInt() and 0xFF) shl 8) or (packetBuf[3].toInt() and 0xFF)
        val actualLen = minOf(len, totalLen)
        val proto = packetBuf[9].toInt() and 0xFF

        when (proto) {
          PROTO_UDP -> handleUdpPacket(packetBuf, ihl, actualLen)
          PROTO_TCP -> handleTcpPacket(packetBuf, ihl, actualLen)
        }
      }
    }
  }

  fun stop() {
    if (!running.compareAndSet(true, false)) return
    scope.cancel()
    tcpSessions.values.toList().forEach { it.close(sendRst = false) }
    udpRelays.values.toList().forEach { it.close() }
    runCatching { tunInput.close() }
    runCatching { tunOutput.close() }
    logger.log("Engine stopped")
  }

  private fun writeToTun(packet: ByteArray) {
    if (!running.get()) return
    synchronized(writeLock) {
      try {
        tunOutput.write(packet)
        rxBytes.addAndGet(packet.size.toLong())
      } catch (_: Exception) {
      }
    }
  }

  private fun handleUdpPacket(buf: ByteArray, ihl: Int, totalLen: Int) {
    if (totalLen < ihl + 8) return
    val srcIpBytes = buf.copyOfRange(12, 16)
    val dstIpBytes = buf.copyOfRange(16, 20)
    val srcPort = ((buf[ihl].toInt() and 0xFF) shl 8) or (buf[ihl + 1].toInt() and 0xFF)
    val dstPort = ((buf[ihl + 2].toInt() and 0xFF) shl 8) or (buf[ihl + 3].toInt() and 0xFF)
    val payloadLen = totalLen - (ihl + 8)
    if (payloadLen <= 0) return

    txBytes.addAndGet(totalLen.toLong())
    val payload = buf.copyOfRange(ihl + 8, totalLen)

    // Drop QUIC (UDP 443) when enabled so apps gracefully use TCP/TLS where SNI split works
    if (dstPort == 443 && strategy.dropQuic) {
      return
    }

    // Intercept DNS (UDP 53) and resolve via DoH
    if (dstPort == 53) {
      dnsQueries.incrementAndGet()
      scope.launch {
        val dnsReply = dohResolver.resolveRawQuery(payload, strategy.dohProvider)
        if (dnsReply != null) {
          val replyPkt = ChecksumUtils.buildIpv4UdpPacket(
            srcIp = dstIpBytes,
            srcPort = 53,
            dstIp = srcIpBytes,
            dstPort = srcPort,
            payload = dnsReply
          )
          writeToTun(replyPkt)
        }
      }
      return
    }

    val key = FlowKey(ipToInt(srcIpBytes), srcPort, ipToInt(dstIpBytes), dstPort)
    val existing = udpRelays[key]
    if (existing != null) {
      existing.lastActiveMs = System.currentTimeMillis()
      scope.launch {
        runCatching {
          existing.channel.write(ByteBuffer.wrap(payload))
        }
      }
      return
    }

    // Create new protected UDP relay
    scope.launch {
      try {
        val ch = DatagramChannel.open()
        if (!vpnService.protect(ch.socket())) {
          ch.close()
          return@launch
        }
        val dstAddr = InetSocketAddress(InetAddress.getByAddress(dstIpBytes), dstPort)
        ch.connect(dstAddr)
        val relay = UdpRelay(key, srcIpBytes, dstIpBytes, ch)
        udpRelays[key] = relay
        ch.write(ByteBuffer.wrap(payload))

        relay.readerJob = scope.launch {
          val recvBuf = ByteBuffer.allocate(2048)
          while (isActive && running.get()) {
            recvBuf.clear()
            val n = try {
              ch.read(recvBuf)
            } catch (_: Exception) {
              break
            }
            if (n <= 0) break
            relay.lastActiveMs = System.currentTimeMillis()
            val data = ByteArray(n)
            recvBuf.flip()
            recvBuf.get(data)
            val pkt = ChecksumUtils.buildIpv4UdpPacket(
              srcIp = dstIpBytes,
              srcPort = dstPort,
              dstIp = srcIpBytes,
              dstPort = srcPort,
              payload = data
            )
            writeToTun(pkt)
          }
          relay.close()
        }
      } catch (_: Exception) {
      }
    }
  }

  private fun handleTcpPacket(buf: ByteArray, ihl: Int, totalLen: Int) {
    if (totalLen < ihl + 20) return
    val srcIpBytes = buf.copyOfRange(12, 16)
    val dstIpBytes = buf.copyOfRange(16, 20)
    val srcPort = ((buf[ihl].toInt() and 0xFF) shl 8) or (buf[ihl + 1].toInt() and 0xFF)
    val dstPort = ((buf[ihl + 2].toInt() and 0xFF) shl 8) or (buf[ihl + 3].toInt() and 0xFF)

    val seqNum = readUint32(buf, ihl + 4)
    val dataOffset = ((buf[ihl + 12].toInt() ushr 4) and 0x0F) * 4
    val flags = buf[ihl + 13].toInt() and 0x3F
    if (ihl + dataOffset > totalLen) return

    val payloadOffset = ihl + dataOffset
    val payloadLen = totalLen - payloadOffset
    txBytes.addAndGet(totalLen.toLong())

    val key = FlowKey(ipToInt(srcIpBytes), srcPort, ipToInt(dstIpBytes), dstPort)

    // RST from client
    if ((flags and FLAG_RST) != 0) {
      tcpSessions[key]?.close(sendRst = false)
      return
    }

    // SYN from client -> initiate protected SocketChannel
    if ((flags and FLAG_SYN) != 0 && (flags and FLAG_ACK) == 0) {
      tcpSessions[key]?.close(sendRst = false)
      val session = TcpSession(key, srcIpBytes, dstIpBytes, seqNum)
      tcpSessions[key] = session

      scope.launch {
        try {
          val ch = SocketChannel.open()
          val sock = ch.socket()
          if (!vpnService.protect(sock)) {
            ch.close()
            session.close(sendRst = true)
            return@launch
          }
          sock.tcpNoDelay = true
          sock.soTimeout = 0
          ch.connect(InetSocketAddress(InetAddress.getByAddress(dstIpBytes), dstPort))
          session.channel = ch

          // Send SYN+ACK to TUN client
          val synAck = ChecksumUtils.buildIpv4TcpPacket(
            srcIp = dstIpBytes,
            srcPort = dstPort,
            dstIp = srcIpBytes,
            dstPort = srcPort,
            seqNum = session.serverSeq,
            ackNum = session.clientAckExpected,
            flags = FLAG_SYN or FLAG_ACK
          )
          session.serverSeq = (session.serverSeq + 1L) and 0xFFFFFFFFL
          writeToTun(synAck)

          // Start upstream reader
          session.readerJob = scope.launch {
            val readBuf = ByteBuffer.allocate(16384)
            while (isActive && running.get() && !session.closed) {
              readBuf.clear()
              val n = try {
                ch.read(readBuf)
              } catch (_: Exception) {
                -1
              }
              if (n < 0) break
              if (n == 0) continue
              readBuf.flip()
              val data = ByteArray(n)
              readBuf.get(data)

              // Segment into <= 1380 byte MSS chunks for TUN
              var off = 0
              while (off < data.size) {
                val chunkLen = minOf(1380, data.size - off)
                val tcpPkt = ChecksumUtils.buildIpv4TcpPacket(
                  srcIp = dstIpBytes,
                  srcPort = dstPort,
                  dstIp = srcIpBytes,
                  dstPort = srcPort,
                  seqNum = session.serverSeq,
                  ackNum = session.clientAckExpected,
                  flags = FLAG_PSH or FLAG_ACK,
                  payload = data,
                  payloadOffset = off,
                  payloadLen = chunkLen
                )
                session.serverSeq = (session.serverSeq + chunkLen.toLong()) and 0xFFFFFFFFL
                writeToTun(tcpPkt)
                off += chunkLen
              }
            }

            if (!session.closed) {
              val finPkt = ChecksumUtils.buildIpv4TcpPacket(
                srcIp = dstIpBytes,
                srcPort = dstPort,
                dstIp = srcIpBytes,
                dstPort = srcPort,
                seqNum = session.serverSeq,
                ackNum = session.clientAckExpected,
                flags = FLAG_FIN or FLAG_ACK
              )
              session.serverSeq = (session.serverSeq + 1L) and 0xFFFFFFFFL
              writeToTun(finPkt)
              session.close(sendRst = false)
            }
          }
        } catch (_: Exception) {
          session.close(sendRst = true)
        }
      }
      return
    }

    val session = tcpSessions[key] ?: return

    // Payload from client
    if (payloadLen > 0) {
      val payload = buf.copyOfRange(payloadOffset, totalLen)
      session.clientAckExpected = (seqNum + payloadLen.toLong()) and 0xFFFFFFFFL

      // Immediately ACK to client
      val ackPkt = ChecksumUtils.buildIpv4TcpPacket(
        srcIp = dstIpBytes,
        srcPort = dstPort,
        dstIp = srcIpBytes,
        dstPort = srcPort,
        seqNum = session.serverSeq,
        ackNum = session.clientAckExpected,
        flags = FLAG_ACK
      )
      writeToTun(ackPkt)

      val ch = session.channel ?: return
      val isInitial = !session.firstPayloadSent
      session.firstPayloadSent = true

      scope.launch {
        try {
          if (isInitial) {
            val segments = DpiDesyncProcessor.planOutboundSegments(payload, payload.size, strategy)
            if (segments.size > 1) {
              splitPackets.incrementAndGet()
              val sni = DpiDesyncProcessor.extractSniHostname(payload, payload.size)
              if (sni != null) {
                logger.log("DPI split (${segments.size}x) -> $sni")
              }
            }
            for (idx in segments.indices) {
              val seg = segments[idx]
              val bb = ByteBuffer.wrap(seg)
              while (bb.hasRemaining()) {
                ch.write(bb)
              }
              if (idx < segments.lastIndex) delay(1L)
            }
          } else {
            val bb = ByteBuffer.wrap(payload)
            while (bb.hasRemaining()) {
              ch.write(bb)
            }
          }
        } catch (_: Exception) {
          session.close(sendRst = true)
        }
      }
    }

    // FIN from client
    if ((flags and FLAG_FIN) != 0) {
      session.clientAckExpected = (session.clientAckExpected + 1L) and 0xFFFFFFFFL
      val finAck = ChecksumUtils.buildIpv4TcpPacket(
        srcIp = dstIpBytes,
        srcPort = dstPort,
        dstIp = srcIpBytes,
        dstPort = srcPort,
        seqNum = session.serverSeq,
        ackNum = session.clientAckExpected,
        flags = FLAG_ACK
      )
      writeToTun(finAck)
      session.close(sendRst = false)
    }
  }

  private fun readUint32(buf: ByteArray, off: Int): Long {
    return ((buf[off].toLong() and 0xFF) shl 24) or
      ((buf[off + 1].toLong() and 0xFF) shl 16) or
      ((buf[off + 2].toLong() and 0xFF) shl 8) or
      (buf[off + 3].toLong() and 0xFF)
  }

  private fun ipToInt(ip: ByteArray): Int {
    return ((ip[0].toInt() and 0xFF) shl 24) or
      ((ip[1].toInt() and 0xFF) shl 16) or
      ((ip[2].toInt() and 0xFF) shl 8) or
      (ip[3].toInt() and 0xFF)
  }

  companion object {
    private const val PROTO_TCP = 6
    private const val PROTO_UDP = 17

    private const val FLAG_FIN = 0x01
    private const val FLAG_SYN = 0x02
    private const val FLAG_RST = 0x04
    private const val FLAG_PSH = 0x08
    private const val FLAG_ACK = 0x10
  }
}
