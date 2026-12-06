package com.example.unet

import android.content.Context
import android.content.SharedPreferences
import com.example.model.DpiStrategy
import org.json.JSONArray

class UNetPreferences(context: Context) {
  private val prefs: SharedPreferences =
    context.applicationContext.getSharedPreferences("umbrin_unet_prefs", Context.MODE_PRIVATE)

  var strategy: DpiStrategy
    get() = DpiStrategy.fromJson(prefs.getString(KEY_STRATEGY, null))
    set(value) {
      prefs.edit().putString(KEY_STRATEGY, value.toJson().toString()).apply()
    }

  var autoStart: Boolean
    get() = prefs.getBoolean(KEY_AUTO_START, false)
    set(value) {
      prefs.edit().putBoolean(KEY_AUTO_START, value).apply()
    }

  var notificationsEnabled: Boolean
    get() = prefs.getBoolean(KEY_NOTIFICATIONS, true)
    set(value) {
      prefs.edit().putBoolean(KEY_NOTIFICATIONS, value).apply()
    }

  var excludedPackages: Set<String>
    get() {
      val raw = prefs.getString(KEY_EXCLUDED_APPS, null) ?: return emptySet()
      return try {
        val arr = JSONArray(raw)
        buildSet {
          for (i in 0 until arr.length()) {
            val pkg = arr.optString(i)
            if (pkg.isNotBlank()) add(pkg)
          }
        }
      } catch (_: Exception) {
        emptySet()
      }
    }
    set(value) {
      val arr = JSONArray()
      value.forEach { arr.put(it) }
      prefs.edit().putString(KEY_EXCLUDED_APPS, arr.toString()).apply()
    }

  companion object {
    private const val KEY_STRATEGY = "dpi_strategy_json"
    private const val KEY_AUTO_START = "auto_start_boot"
    private const val KEY_NOTIFICATIONS = "notifications_enabled"
    private const val KEY_EXCLUDED_APPS = "excluded_apps_json"
  }
}
