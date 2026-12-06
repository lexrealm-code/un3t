package com.example.model

import org.json.JSONArray
import org.json.JSONObject

enum class UNetConnectionState {
  DISCONNECTED,
  CONNECTING,
  CONNECTED,
  ERROR
}

enum class BypassPreset {
  AUTO_SMART,
  TLS_SNI_SPLIT,
  MULTI_DESYNC,
  HTTP_TLS_HYBRID
}

enum class DohProvider(val endpoint: String, val fallbackIp: String) {
  CLOUDFLARE("https://1.1.1.1/dns-query", "1.1.1.1"),
  GOOGLE("https://dns.google/dns-query", "8.8.8.8"),
  QUAD9("https://dns.quad9.net/dns-query", "9.9.9.9"),
  SYSTEM("", "1.1.1.1")
}

data class DpiStrategy(
  val preset: BypassPreset = BypassPreset.AUTO_SMART,
  val tlsSniSplit: Boolean = true,
  val multiChunk: Boolean = false,
  val splitChunkBytes: Int = 2,
  val dropQuic: Boolean = true,
  val httpHostMix: Boolean = true,
  val dohProvider: DohProvider = DohProvider.CLOUDFLARE
) {
  fun toJson(): JSONObject = JSONObject().apply {
    put("preset", preset.name)
    put("tlsSniSplit", tlsSniSplit)
    put("multiChunk", multiChunk)
    put("splitChunkBytes", splitChunkBytes)
    put("dropQuic", dropQuic)
    put("httpHostMix", httpHostMix)
    put("dohProvider", dohProvider.name)
  }

  companion object {
    fun fromJson(raw: String?): DpiStrategy {
      if (raw.isNullOrBlank()) return DpiStrategy()
      return try {
        val obj = JSONObject(raw)
        DpiStrategy(
          preset = runCatching { BypassPreset.valueOf(obj.optString("preset", "AUTO_SMART")) }
            .getOrDefault(BypassPreset.AUTO_SMART),
          tlsSniSplit = obj.optBoolean("tlsSniSplit", true),
          multiChunk = obj.optBoolean("multiChunk", false),
          splitChunkBytes = obj.optInt("splitChunkBytes", 2).coerceIn(1, 32),
          dropQuic = obj.optBoolean("dropQuic", true),
          httpHostMix = obj.optBoolean("httpHostMix", true),
          dohProvider = runCatching { DohProvider.valueOf(obj.optString("dohProvider", "CLOUDFLARE")) }
            .getOrDefault(DohProvider.CLOUDFLARE)
        )
      } catch (_: Exception) {
        DpiStrategy()
      }
    }
  }
}

data class UNetStats(
  val rxBytes: Long = 0L,
  val txBytes: Long = 0L,
  val splitPackets: Long = 0L,
  val dnsQueries: Long = 0L,
  val uptimeSec: Long = 0L
) {
  fun toJson(): JSONObject = JSONObject().apply {
    put("rxBytes", rxBytes)
    put("txBytes", txBytes)
    put("splitPackets", splitPackets)
    put("dnsQueries", dnsQueries)
    put("uptimeSec", uptimeSec)
  }
}

data class DiagnosticsResult(
  val summary: String,
  val dohLatencyMs: Long,
  val tlsLatencyMs: Long,
  val recommendedPreset: BypassPreset,
  val appliedStrategy: DpiStrategy
) {
  fun toJson(): JSONObject = JSONObject().apply {
    put("summary", summary)
    put("dohLatencyMs", dohLatencyMs)
    put("tlsLatencyMs", tlsLatencyMs)
    put("recommendedPreset", recommendedPreset.name)
    put("appliedStrategy", appliedStrategy.toJson())
  }
}

data class AppInfoItem(
  val name: String,
  val pkg: String
) {
  fun toJson(): JSONObject = JSONObject().apply {
    put("name", name)
    put("pkg", pkg)
  }

  companion object {
    fun listToJsonArray(items: List<AppInfoItem>): JSONArray = JSONArray().apply {
      items.forEach { put(it.toJson()) }
    }
  }
}
