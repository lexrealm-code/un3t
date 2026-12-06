package com.example.unet

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import com.example.model.AppInfoItem
import com.example.model.DiagnosticsResult
import com.example.model.DpiStrategy
import com.example.model.UNetConnectionState
import com.example.model.UNetStats
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray

class UNetManager private constructor(private val appContext: Context) {

  val preferences = UNetPreferences(appContext)
  val logger = UNetLogger()

  private val _connectionState = MutableStateFlow(UNetConnectionState.DISCONNECTED)
  val connectionState: StateFlow<UNetConnectionState> = _connectionState.asStateFlow()

  private val _stats = MutableStateFlow(UNetStats())
  val stats: StateFlow<UNetStats> = _stats.asStateFlow()

  private val _strategy = MutableStateFlow(preferences.strategy)
  val strategy: StateFlow<DpiStrategy> = _strategy.asStateFlow()

  @Volatile
  private var onStrategyUpdatedHook: ((DpiStrategy) -> Unit)? = null

  fun registerEngineHook(hook: ((DpiStrategy) -> Unit)?) {
    onStrategyUpdatedHook = hook
  }

  fun updateConnectionState(state: UNetConnectionState) {
    _connectionState.value = state
    if (state == UNetConnectionState.DISCONNECTED) {
      _stats.value = UNetStats()
    }
  }

  fun updateStats(newStats: UNetStats) {
    _stats.value = newStats
  }

  fun updateStrategy(newStrategy: DpiStrategy) {
    preferences.strategy = newStrategy
    _strategy.value = newStrategy
    onStrategyUpdatedHook?.invoke(newStrategy)
  }

  fun getStatusJson(): String {
    val obj = _stats.value.toJson()
    obj.put("state", _connectionState.value.name)
    obj.put("strategy", _strategy.value.toJson())
    return obj.toString()
  }

  suspend fun runDiagnostics(): DiagnosticsResult {
    val result = UNetDiagnostics.runProbe(_strategy.value, logger)
    updateStrategy(result.appliedStrategy)
    return result
  }

  fun getInstalledLaunchableApps(): List<AppInfoItem> {
    val pm = appContext.packageManager
    val intent = Intent(Intent.ACTION_MAIN, null).apply {
      addCategory(Intent.CATEGORY_LAUNCHER)
    }
    val resolved = pm.queryIntentActivities(intent, PackageManager.MATCH_ALL)
    val seen = HashSet<String>()
    val items = mutableListOf<AppInfoItem>()
    for (ri in resolved) {
      val pkg = ri.activityInfo?.packageName ?: continue
      if (pkg == appContext.packageName || !seen.add(pkg)) continue
      val label = ri.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() } ?: pkg
      items.add(AppInfoItem(name = label, pkg = pkg))
    }
    return items.sortedBy { it.name.lowercase() }
  }

  fun setExcludedAppsFromJson(jsonArrayStr: String) {
    try {
      val arr = JSONArray(jsonArrayStr)
      val set = buildSet {
        for (i in 0 until arr.length()) {
          val pkg = arr.optString(i)
          if (pkg.isNotBlank()) add(pkg)
        }
      }
      preferences.excludedPackages = set
      logger.log("Split tunneling updated (${set.size} apps bypassed)")
    } catch (_: Exception) {
    }
  }

  fun getExcludedAppsJson(): String {
    val arr = JSONArray()
    preferences.excludedPackages.forEach { arr.put(it) }
    return arr.toString()
  }

  companion object {
    @Volatile
    private var instance: UNetManager? = null

    fun getInstance(context: Context): UNetManager {
      return instance ?: synchronized(this) {
        instance ?: UNetManager(context.applicationContext).also { instance = it }
      }
    }
  }
}
