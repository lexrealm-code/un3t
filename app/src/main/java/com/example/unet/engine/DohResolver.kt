package com.example.unet.engine

import android.net.VpnService
import android.util.LruCache
import com.example.model.DohProvider
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory

class DohResolver(private val vpnService: VpnService?) {

  private data class CachedEntry(val response: ByteArray, val expiresAtMs: Long)

  private val cache = LruCache<String, CachedEntry>(256)
  private val dnsMediaType = "application/dns-message".toMediaType()

  private val client: OkHttpClient = OkHttpClient.Builder()
    .connectTimeout(4, TimeUnit.SECONDS)
    .readTimeout(4, TimeUnit.SECONDS)
    .writeTimeout(4, TimeUnit.SECONDS)
    .socketFactory(ProtectedSocketFactory(vpnService))
    .build()

  fun resolveRawQuery(query: ByteArray, provider: DohProvider): ByteArray? {
    if (query.size < 12) return null
    val cacheKey = buildCacheKey(query)
    val now = System.currentTimeMillis()
    if (cacheKey != null) {
      val cached = synchronized(cache) { cache.get(cacheKey) }
      if (cached != null && cached.expiresAtMs > now) {
        val patched = cached.response.copyOf()
        // Patch Transaction ID (first 2 bytes) to match incoming query
        patched[0] = query[0]
        patched[1] = query[1]
        return patched
      }
    }

    val response = if (provider != DohProvider.SYSTEM && provider.endpoint.isNotEmpty()) {
      resolveViaHttps(query, provider.endpoint) ?: resolveViaUdp(query, provider.fallbackIp)
    } else {
      resolveViaUdp(query, provider.fallbackIp)
    }

    if (response != null && response.size >= 12 && cacheKey != null) {
      synchronized(cache) {
        cache.put(cacheKey, CachedEntry(response.copyOf(), now + 60_000L))
      }
    }
    return response
  }

  private fun resolveViaHttps(query: ByteArray, endpoint: String): ByteArray? {
    return try {
      val request = Request.Builder()
        .url(endpoint)
        .header("Accept", "application/dns-message")
        .post(query.toRequestBody(dnsMediaType))
        .build()
      client.newCall(request).execute().use { resp ->
        if (resp.isSuccessful) resp.body?.bytes() else null
      }
    } catch (_: Exception) {
      null
    }
  }

  private fun resolveViaUdp(query: ByteArray, dnsIp: String): ByteArray? {
    var socket: DatagramSocket? = null
    return try {
      socket = DatagramSocket()
      vpnService?.protect(socket)
      socket.soTimeout = 3000
      val addr = InetAddress.getByName(dnsIp)
      socket.send(DatagramPacket(query, query.size, addr, 53))
      val buf = ByteArray(1500)
      val reply = DatagramPacket(buf, buf.size)
      socket.receive(reply)
      buf.copyOf(reply.length)
    } catch (_: Exception) {
      null
    } finally {
      try {
        socket?.close()
      } catch (_: Exception) {
      }
    }
  }

  private fun buildCacheKey(query: ByteArray): String? {
    return try {
      var pos = 12
      val sb = StringBuilder()
      while (pos < query.size) {
        val labelLen = query[pos].toInt() and 0xFF
        if (labelLen == 0) {
          pos++
          break
        }
        if ((labelLen and 0xC0) == 0xC0 || pos + 1 + labelLen > query.size) return null
        if (sb.isNotEmpty()) sb.append('.')
        sb.append(String(query, pos + 1, labelLen, Charsets.US_ASCII).lowercase())
        pos += 1 + labelLen
      }
      if (pos + 4 > query.size) return null
      val qtype = ((query[pos].toInt() and 0xFF) shl 8) or (query[pos + 1].toInt() and 0xFF)
      "${sb}:$qtype"
    } catch (_: Exception) {
      null
    }
  }

  private class ProtectedSocketFactory(private val vpn: VpnService?) : SocketFactory() {
    private val delegate = getDefault()

    override fun createSocket(): Socket = delegate.createSocket().also { vpn?.protect(it) }
    override fun createSocket(host: String?, port: Int): Socket =
      delegate.createSocket(host, port).also { vpn?.protect(it) }
    override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
      delegate.createSocket(host, port, localHost, localPort).also { vpn?.protect(it) }
    override fun createSocket(host: InetAddress?, port: Int): Socket =
      delegate.createSocket(host, port).also { vpn?.protect(it) }
    override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
      delegate.createSocket(address, port, localAddress, localPort).also { vpn?.protect(it) }
  }
}
