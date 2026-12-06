package com.example

import android.content.Context
import android.webkit.JavascriptInterface
import com.example.model.AppInfoItem
import com.example.model.DpiStrategy
import com.example.unet.UNetManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.json.JSONObject

class WebBridge(
  private val context: Context,
  private val scope: CoroutineScope,
  private val onRequestStartVpn: () -> Unit,
  private val onRequestStopVpn: () -> Unit,
  private val onThemeChanged: (String) -> Unit,
  private val onDiagnosticsCompleted: (String) -> Unit
) {

  private val manager = UNetManager.getInstance(context)

  @JavascriptInterface
  fun startUNet() {
    scope.launch(Dispatchers.Main) {
      onRequestStartVpn()
    }
  }

  @JavascriptInterface
  fun stopUNet() {
    scope.launch(Dispatchers.Main) {
      onRequestStopVpn()
    }
  }

  @JavascriptInterface
  fun getStatus(): String = manager.getStatusJson()

  @JavascriptInterface
  fun getStrategy(): String = manager.strategy.value.toJson().toString()

  @JavascriptInterface
  fun setStrategy(jsonStr: String) {
    val parsed = DpiStrategy.fromJson(jsonStr)
    manager.updateStrategy(parsed)
  }

  @JavascriptInterface
  fun runDiagnostics() {
    scope.launch {
      val result = manager.runDiagnostics()
      val json = result.toJson().toString()
      launch(Dispatchers.Main) {
        onDiagnosticsCompleted(json)
      }
    }
  }

  @JavascriptInterface
  fun getLogs(): String = manager.logger.getAllText()

  @JavascriptInterface
  fun clearLogs() {
    manager.logger.clear()
  }

  @JavascriptInterface
  fun isAutoStart(): Boolean = manager.preferences.autoStart

  @JavascriptInterface
  fun setAutoStart(enabled: Boolean) {
    manager.preferences.autoStart = enabled
    manager.logger.log("Auto-start ${if (enabled) "enabled" else "disabled"}")
  }

  @JavascriptInterface
  fun isNotificationsEnabled(): Boolean = manager.preferences.notificationsEnabled

  @JavascriptInterface
  fun setNotificationsEnabled(enabled: Boolean) {
    manager.preferences.notificationsEnabled = enabled
    manager.logger.log("Notifications ${if (enabled) "enabled" else "muted"}")
  }

  @JavascriptInterface
  fun getInstalledApps(): String {
    val apps = manager.getInstalledLaunchableApps()
    return AppInfoItem.listToJsonArray(apps).toString()
  }

  @JavascriptInterface
  fun getExcludedApps(): String = manager.getExcludedAppsJson()

  @JavascriptInterface
  fun setExcludedApps(jsonArrayStr: String) {
    manager.setExcludedAppsFromJson(jsonArrayStr)
  }

  @JavascriptInterface
  fun setTheme(theme: String) {
    scope.launch(Dispatchers.Main) {
      onThemeChanged(theme)
    }
  }

  @JavascriptInterface
  fun getDeviceInfo(): String = JSONObject().apply {
    put("sdk", android.os.Build.VERSION.SDK_INT)
    put("model", android.os.Build.MODEL)
  }.toString()
}
