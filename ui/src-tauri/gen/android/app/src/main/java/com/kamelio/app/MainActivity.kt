package com.kamelio.app

import android.Manifest
import android.annotation.SuppressLint
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat

class MainActivity : TauriActivity() {
  private var mainWebView: WebView? = null
  private var notificationPermAsked: Boolean = false
  private var permissionRequestInFlight: Boolean = false
  private val permissionRequestQueue = ArrayDeque<Pair<Array<String>, (Boolean) -> Unit>>()
  private var activePermissionCallback: ((Boolean) -> Unit)? = null
  private lateinit var spacePermissionLauncher: ActivityResultLauncher<Array<String>>

  private fun enqueuePermissionRequest(
    permissions: Array<String>,
    callback: (Boolean) -> Unit,
  ) {
    permissionRequestQueue.addLast(permissions to callback)
    drainPermissionRequestQueue()
  }

  private fun drainPermissionRequestQueue() {
    if (permissionRequestInFlight || isFinishing || isDestroyed) return
    val next = permissionRequestQueue.removeFirstOrNull() ?: return
    permissionRequestInFlight = true
    activePermissionCallback = next.second
    try {
      spacePermissionLauncher.launch(next.first)
    } catch (_: Exception) {
      permissionRequestInFlight = false
      val cb = activePermissionCallback
      activePermissionCallback = null
      try {
        cb?.invoke(false)
      } finally {
        drainPermissionRequestQueue()
      }
    }
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
    // WryActivity.requestPermissions(RustWebChromeClient が使用)と競合しない専用のランチャーを使う。
    spacePermissionLauncher = registerForActivityResult(
      ActivityResultContracts.RequestMultiplePermissions(),
    ) { results ->
      permissionRequestInFlight = false
      val cb = activePermissionCallback
      activePermissionCallback = null
      val allGranted = results.isNotEmpty() && results.values.all { it }
      try {
        cb?.invoke(allGranted)
      } finally {
        drainPermissionRequestQueue()
      }
    }
    SpaceForegroundService.onNotificationAction = { action ->
      runOnUiThread {
        dispatchSpaceActionToWeb(action)
      }
    }
  }

  @SuppressLint("SetJavaScriptEnabled")
  override fun onWebViewCreate(webView: WebView) {
    super.onWebViewCreate(webView)
    mainWebView = webView
    webView.settings.mediaPlaybackRequiresUserGesture = false
    webView.addJavascriptInterface(AndroidSpaceJsBridge(), "__kamelioAndroidSpace")
  }

  override fun onPause() {
    super.onPause()
    if (SpaceForegroundService.isSpaceActive) {
      // WryActivity.onPause() が WebView.onPause() を呼んでメディア・WebRTC を止めるため、
      // 音声スペース参加中は即座に WebView とタイマーを再開してバックグラウンドでも
      // 受信音声とマイク入力を維持する。
      mainWebView?.onResume()
      mainWebView?.resumeTimers()
    }
  }

  override fun onResume() {
    super.onResume()
    mainWebView?.resumeTimers()
  }

  override fun onDestroy() {
    SpaceForegroundService.onNotificationAction = null
    activePermissionCallback = null
    permissionRequestQueue.clear()
    permissionRequestInFlight = false
    if (isFinishing) {
      SpaceForegroundService.stop(this)
    }
    mainWebView = null
    super.onDestroy()
  }

  /** ローカルバンドル(Tauri WebView オリジン)からの呼び出しのみを厳密に許可する。 */
  private fun isTrustedAppWebOrigin(): Boolean {
    val rawUrl = mainWebView?.url ?: return false
    val uri = try {
      Uri.parse(rawUrl)
    } catch (_: Exception) {
      return false
    }
    if (uri.userInfo != null) return false
    val scheme = uri.scheme?.lowercase() ?: return false
    val host = uri.host?.lowercase() ?: return false
    if (host == "tauri.localhost" && (scheme == "http" || scheme == "https")) {
      return true
    }
    return BuildConfig.DEBUG && scheme == "http" && (host == "localhost" || host == "127.0.0.1")
  }

  private fun dispatchMicPermissionResult(requestId: Int, granted: Boolean) {
    val wv = mainWebView ?: return
    val js =
      "window.dispatchEvent(new CustomEvent('kamelio:android-mic-permission',{detail:{requestId:$requestId,granted:$granted}}));"
    wv.evaluateJavascript(js, null)
  }

  private fun dispatchSpaceActionToWeb(action: String) {
    val safe = when (action) {
      "mute", "leave" -> action
      else -> return
    }
    val wv = mainWebView ?: return
    if (!isTrustedAppWebOrigin()) return
    val js =
      "window.dispatchEvent(new CustomEvent('kamelio:android-space-action',{detail:{action:'$safe'}}));"
    wv.evaluateJavascript(js, null)
  }

  private inner class AndroidSpaceJsBridge {
    @JavascriptInterface
    fun startOrUpdate(title: String?, subtitle: String?, micActive: Boolean) {
      runOnUiThread {
        if (!isTrustedAppWebOrigin()) return@runOnUiThread
        val safeTitle = title?.take(120) ?: "音声スペース"
        val safeSubtitle = subtitle?.take(160) ?: "音声スペースに参加中"
        SpaceForegroundService.startOrUpdate(this@MainActivity, safeTitle, safeSubtitle, micActive)
      }
    }

    @JavascriptInterface
    fun stop() {
      runOnUiThread {
        if (!isTrustedAppWebOrigin()) return@runOnUiThread
        SpaceForegroundService.stop(this@MainActivity)
      }
    }

    @JavascriptInterface
    fun requestNotificationPermission() {
      runOnUiThread {
        if (!isTrustedAppWebOrigin()) return@runOnUiThread
        if (notificationPermAsked || Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return@runOnUiThread
        notificationPermAsked = true
        val perm = Manifest.permission.POST_NOTIFICATIONS
        if (ContextCompat.checkSelfPermission(this@MainActivity, perm) != PackageManager.PERMISSION_GRANTED) {
          enqueuePermissionRequest(arrayOf(perm)) { _ -> }
        }
      }
    }

    @JavascriptInterface
    fun prepareMicrophone(requestId: Int, title: String?, subtitle: String?) {
      runOnUiThread {
        if (!isTrustedAppWebOrigin()) {
          dispatchMicPermissionResult(requestId, false)
          return@runOnUiThread
        }
        val safeTitle = title?.take(120) ?: "音声スペース"
        val safeSubtitle = subtitle?.take(160) ?: "発言中（マイクオン）"
        val hasMic =
          ContextCompat.checkSelfPermission(this@MainActivity, Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED
        val hasAudioSettings =
          ContextCompat.checkSelfPermission(
            this@MainActivity,
            Manifest.permission.MODIFY_AUDIO_SETTINGS,
          ) == PackageManager.PERMISSION_GRANTED

        if (hasMic && hasAudioSettings) {
          SpaceForegroundService.startOrUpdate(this@MainActivity, safeTitle, safeSubtitle, true)
          dispatchMicPermissionResult(requestId, true)
          return@runOnUiThread
        }

        val needed = arrayOf(
          Manifest.permission.RECORD_AUDIO,
          Manifest.permission.MODIFY_AUDIO_SETTINGS,
        )
        enqueuePermissionRequest(needed) { granted ->
          val ok =
            granted &&
              ContextCompat.checkSelfPermission(
                this@MainActivity,
                Manifest.permission.RECORD_AUDIO,
              ) == PackageManager.PERMISSION_GRANTED
          if (ok) {
            SpaceForegroundService.startOrUpdate(this@MainActivity, safeTitle, safeSubtitle, true)
          }
          dispatchMicPermissionResult(requestId, ok)
        }
      }
    }
  }
}
