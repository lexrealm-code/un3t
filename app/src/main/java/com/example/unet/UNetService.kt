package com.example.unet

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.R
import com.example.model.UNetConnectionState
import com.example.unet.engine.UNetCoreEngine

class UNetService : VpnService() {

  private lateinit var manager: UNetManager
  private var tunInterface: ParcelFileDescriptor? = null
  private var coreEngine: UNetCoreEngine? = null

  override fun onCreate() {
    super.onCreate()
    manager = UNetManager.getInstance(this)
    createNotificationChannel()
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    if (intent?.action == ACTION_STOP) {
      stopTunnel()
      return START_NOT_STICKY
    }

    startAsForeground()
    if (tunInterface == null) {
      startTunnel()
    }
    return START_STICKY
  }

  private fun startAsForeground() {
    val notification = buildNotification()
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      startForeground(
        NOTIFICATION_ID,
        notification,
        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
      )
    } else {
      startForeground(NOTIFICATION_ID, notification)
    }
  }

  private fun startTunnel() {
    try {
      manager.updateConnectionState(UNetConnectionState.CONNECTING)
      manager.logger.log("Service started")

      val builder = Builder()
        .setSession(getString(R.string.vpn_service_name))
        .setMtu(1500)
        .addAddress("10.8.0.2", 24)
        .addDnsServer("10.8.0.1")
        .addRoute("0.0.0.0", 0)

      // Always exclude Umbrin itself so protected/DoH sockets never loop into TUN
      runCatching { builder.addDisallowedApplication(packageName) }

      // User-selected split tunneling exclusions
      for (pkg in manager.preferences.excludedPackages) {
        runCatching { builder.addDisallowedApplication(pkg) }
      }

      val pfd = builder.establish()
      if (pfd == null) {
        manager.logger.log("VPN interface could not be established")
        manager.updateConnectionState(UNetConnectionState.ERROR)
        stopSelf()
        return
      }

      tunInterface = pfd
      val strategy = manager.strategy.value
      val engine = UNetCoreEngine(
        vpnService = this,
        tunFd = pfd,
        strategy = strategy,
        logger = manager.logger,
        onStats = { stats -> manager.updateStats(stats) }
      )
      coreEngine = engine
      manager.registerEngineHook { updated -> engine.updateStrategy(updated) }
      engine.start()
      manager.updateConnectionState(UNetConnectionState.CONNECTED)
    } catch (e: Exception) {
      manager.logger.log("Tunnel error: ${e.message ?: "unknown"}")
      manager.updateConnectionState(UNetConnectionState.ERROR)
      stopTunnel()
    }
  }

  private fun stopTunnel() {
    manager.registerEngineHook(null)
    coreEngine?.stop()
    coreEngine = null
    runCatching { tunInterface?.close() }
    tunInterface = null
    manager.updateConnectionState(UNetConnectionState.DISCONNECTED)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
      stopForeground(STOP_FOREGROUND_REMOVE)
    } else {
      @Suppress("DEPRECATION")
      stopForeground(true)
    }
    stopSelf()
  }

  override fun onRevoke() {
    manager.logger.log("VPN permission revoked by system")
    stopTunnel()
    super.onRevoke()
  }

  override fun onDestroy() {
    stopTunnel()
    super.onDestroy()
  }

  private fun createNotificationChannel() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      val nm = getSystemService(NotificationManager::class.java)
      val channel = NotificationChannel(
        CHANNEL_ID,
        getString(R.string.notification_channel_name),
        NotificationManager.IMPORTANCE_LOW
      ).apply {
        description = getString(R.string.notification_channel_desc)
        setShowBadge(false)
      }
      nm.createNotificationChannel(channel)
    }
  }

  private fun buildNotification(): Notification {
    val openIntent = PendingIntent.getActivity(
      this,
      0,
      Intent(this, MainActivity::class.java).apply {
        flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
      },
      PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )

    val stopIntent = PendingIntent.getService(
      this,
      1,
      Intent(this, UNetService::class.java).apply { action = ACTION_STOP },
      PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )

    val showDetails = manager.preferences.notificationsEnabled
    val contentText = if (showDetails) {
      "${getString(R.string.notification_text_active)} · ${manager.strategy.value.preset.name}"
    } else {
      getString(R.string.notification_text_active)
    }

    return NotificationCompat.Builder(this, CHANNEL_ID)
      .setSmallIcon(R.mipmap.ic_launcher)
      .setContentTitle(getString(R.string.notification_title_active))
      .setContentText(contentText)
      .setOngoing(true)
      .setOnlyAlertOnce(true)
      .setSilent(!showDetails)
      .setContentIntent(openIntent)
      .addAction(0, getString(R.string.notification_action_stop), stopIntent)
      .build()
  }

  companion object {
    const val ACTION_START = "com.example.unet.START"
    const val ACTION_STOP = "com.example.unet.STOP"
    const val EXTRA_APP_STARTED = "extra_app_started"
    private const val CHANNEL_ID = "umbrin_unet_channel"
    private const val NOTIFICATION_ID = 1042
  }
}
