package com.example

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color as ComposeColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.model.UNetConnectionState
import com.example.ui.theme.MyApplicationTheme
import com.example.unet.UNetManager
import com.example.unet.VpnController
import org.json.JSONObject

class MainActivity : ComponentActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    enableEdgeToEdge(
      statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
      navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT)
    )
    setContent {
      MyApplicationTheme(darkTheme = true, dynamicColor = false) {
        UmbrinRootScreen(
          onUpdateSystemBars = { isLight ->
            val style = if (isLight) {
              SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT)
            } else {
              SystemBarStyle.dark(Color.TRANSPARENT)
            }
            enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
          },
          onExitApp = { finish() }
        )
      }
    }
  }
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
fun UmbrinRootScreen(
  onUpdateSystemBars: (Boolean) -> Unit,
  onExitApp: () -> Unit
) {
  val context = LocalContext.current
  val scope = rememberCoroutineScope()
  val manager = remember { UNetManager.getInstance(context) }
  val vpnController = remember { VpnController(context) }

  val connectionState by manager.connectionState.collectAsStateWithLifecycle()
  val stats by manager.stats.collectAsStateWithLifecycle()
  val strategy by manager.strategy.collectAsStateWithLifecycle()
  val logsText by manager.logger.logsText.collectAsStateWithLifecycle()

  var isLightTheme by remember { mutableStateOf(false) }
  var webViewRef by remember { mutableStateOf<WebView?>(null) }

  val vpnConsentLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.StartActivityForResult()
  ) { result ->
    if (result.resultCode == Activity.RESULT_OK) {
      vpnController.startVpnService()
    } else {
      manager.logger.log("VPN permission denied by user")
      manager.updateConnectionState(UNetConnectionState.DISCONNECTED)
    }
  }

  val startVpnWithConsent: () -> Unit = remember(vpnController) {
    {
      val prepareIntent = vpnController.prepareVpnIntent()
      if (prepareIntent != null) {
        vpnConsentLauncher.launch(prepareIntent)
      } else {
        vpnController.startVpnService()
      }
    }
  }

  val notificationLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.RequestPermission()
  ) { _ ->
    startVpnWithConsent()
  }

  val requestStartVpn: () -> Unit = remember {
    {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
        manager.preferences.notificationsEnabled &&
        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
        PackageManager.PERMISSION_GRANTED
      ) {
        notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
      } else {
        startVpnWithConsent()
      }
    }
  }

  val bridge = remember {
    WebBridge(
      context = context,
      scope = scope,
      onRequestStartVpn = requestStartVpn,
      onRequestStopVpn = { vpnController.stopVpnService() },
      onThemeChanged = { theme ->
        val light = theme == "light"
        isLightTheme = light
        onUpdateSystemBars(light)
      },
      onDiagnosticsCompleted = { resJson ->
        val escaped = JSONObject.quote(resJson)
        webViewRef?.evaluateJavascript("window.onDiagnosticsResult && window.onDiagnosticsResult($escaped);", null)
      }
    )
  }

  // Push live state, stats, and logs to WebView
  LaunchedEffect(connectionState, strategy, webViewRef) {
    val wv = webViewRef ?: return@LaunchedEffect
    val payload = JSONObject().apply {
      put("state", connectionState.name)
      put("strategy", strategy.toJson())
    }.toString()
    wv.evaluateJavascript("window.onUNetStateChanged && window.onUNetStateChanged(${JSONObject.quote(payload)});", null)
  }

  LaunchedEffect(stats, webViewRef) {
    val wv = webViewRef ?: return@LaunchedEffect
    val payload = stats.toJson().toString()
    wv.evaluateJavascript("window.onUNetStats && window.onUNetStats(${JSONObject.quote(payload)});", null)
  }

  LaunchedEffect(logsText, webViewRef) {
    val wv = webViewRef ?: return@LaunchedEffect
    wv.evaluateJavascript("window.onUNetLogsUpdated && window.onUNetLogsUpdated(${JSONObject.quote(logsText)});", null)
  }

  BackHandler {
    val wv = webViewRef
    if (wv != null) {
      wv.evaluateJavascript("window.handleAndroidBack ? window.handleAndroidBack() : false") { res ->
        if (res != "true") {
          onExitApp()
        }
      }
    } else {
      onExitApp()
    }
  }

  val bgColor = if (isLightTheme) ComposeColor(0xFFF2F3F7) else ComposeColor(0xFF0A0A0A)

  Box(
    modifier = Modifier
      .fillMaxSize()
      .background(bgColor)
      .windowInsetsPadding(WindowInsets.safeDrawing)
  ) {
    AndroidView(
      modifier = Modifier
        .fillMaxSize()
        .testTag("umbrin_webview"),
      factory = { ctx ->
        WebView(ctx).apply {
          layoutParams = ViewGroup.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
          )
          setBackgroundColor(Color.TRANSPARENT)
          settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = true
            cacheMode = WebSettings.LOAD_DEFAULT
            mediaPlaybackRequiresUserGesture = false
            useWideViewPort = true
            loadWithOverviewMode = true
            setSupportZoom(false)
          }
          webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(
              view: WebView?,
              request: WebResourceRequest?
            ): Boolean {
              val url = request?.url?.toString() ?: return true
              return !url.startsWith("file:///android_asset/")
            }

            override fun onPageFinished(view: WebView?, url: String?) {
              super.onPageFinished(view, url)
              webViewRef = view
            }
          }
          addJavascriptInterface(bridge, "Umbrin")
          loadUrl("file:///android_asset/index.html")
          webViewRef = this
        }
      }
    )
  }
}
