package com.example.unet

import com.example.model.BypassPreset
import com.example.model.DiagnosticsResult
import com.example.model.DohProvider
import com.example.model.DpiStrategy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.InetSocketAddress
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object UNetDiagnostics {

  private val client = OkHttpClient.Builder()
    .connectTimeout(4, TimeUnit.SECONDS)
    .readTimeout(4, TimeUnit.SECONDS)
    .build()

  suspend fun runProbe(current: DpiStrategy, logger: UNetLogger): DiagnosticsResult =
    withContext(Dispatchers.IO) {
      logger.log("DPI Probe started...")
      val dohLatency = measureDohLatency(current.dohProvider)
      val tlsLatency = measureTlsHandshakeLatency("1.1.1.1", 443)

      val recommended = when {
        dohLatency < 0 -> BypassPreset.MULTI_DESYNC
        tlsLatency in 1..250 -> BypassPreset.AUTO_SMART
        else -> BypassPreset.TLS_SNI_SPLIT
      }

      val applied = when (recommended) {
        BypassPreset.MULTI_DESYNC -> current.copy(
          preset = BypassPreset.MULTI_DESYNC,
          tlsSniSplit = true,
          multiChunk = true,
          splitChunkBytes = 2,
          dropQuic = true,
          dohProvider = DohProvider.CLOUDFLARE
        )
        BypassPreset.TLS_SNI_SPLIT -> current.copy(
          preset = BypassPreset.TLS_SNI_SPLIT,
          tlsSniSplit = true,
          multiChunk = false,
          splitChunkBytes = 2,
          dropQuic = true
        )
        else -> current.copy(
          preset = BypassPreset.AUTO_SMART,
          tlsSniSplit = true,
          multiChunk = false,
          splitChunkBytes = 2,
          dropQuic = true,
          httpHostMix = true
        )
      }

      val summary = if (tlsLatency > 0 && dohLatency > 0) {
        "Optimal path verified"
      } else if (tlsLatency > 0) {
        "TLS reachable; DoH switched to Cloudflare"
      } else {
        "Network restricted; Multi-Desync enabled"
      }

      logger.log("Probe complete: DoH=${dohLatency}ms, TLS=${tlsLatency}ms -> ${recommended.name}")
      DiagnosticsResult(
        summary = summary,
        dohLatencyMs = dohLatency.coerceAtLeast(0),
        tlsLatencyMs = tlsLatency.coerceAtLeast(0),
        recommendedPreset = recommended,
        appliedStrategy = applied
      )
    }

  private fun measureDohLatency(provider: DohProvider): Long {
    val url = if (provider.endpoint.isNotEmpty()) provider.endpoint else DohProvider.CLOUDFLARE.endpoint
    // Minimal DNS wire query for example.com A record
    val query = byteArrayOf(
      0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(),
      'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
      0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
      0x00, 0x00, 0x01, 0x00, 0x01
    )
    val start = System.currentTimeMillis()
    return try {
      val req = Request.Builder()
        .url(url)
        .header("Accept", "application/dns-message")
        .post(query.toRequestBody("application/dns-message".toMediaType()))
        .build()
      client.newCall(req).execute().use { resp ->
        if (resp.isSuccessful) System.currentTimeMillis() - start else -1L
      }
    } catch (_: Exception) {
      -1L
    }
  }

  private fun measureTlsHandshakeLatency(host: String, port: Int): Long {
    val start = System.currentTimeMillis()
    return try {
      val socket = SSLSocketFactory.getDefault().createSocket() as SSLSocket
      socket.use { s ->
        s.soTimeout = 3500
        s.connect(InetSocketAddress(host, port), 3500)
        s.startHandshake()
        System.currentTimeMillis() - start
      }
    } catch (_: Exception) {
      -1L
    }
  }
}
