package com.kamelio.app

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat

/**
 * 音声スペース参加中のバックグラウンド維持を行う Foreground Service。
 *
 * - リスナー / ミュート中: `FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK` で音声受信を維持する。
 * - 話者のマイクオン中: `MEDIA_PLAYBACK | MICROPHONE` に昇格し、他アプリ使用中や画面オフ中も
 *   Android OS によるマイク入力の無音化・切断を防ぐ。
 * - `PARTIAL_WAKE_LOCK` と `AudioFocus` を保持し、退出・終了・タスク削除時に確実に解放する。
 */
class SpaceForegroundService : Service() {
  companion object {
    private const val TAG = "KamelioSpaceFgs"
    private const val CHANNEL_ID = "kamelio_space_ongoing"
    private const val NOTIFICATION_ID = 41001
    private const val MAX_WAKELOCK_MS = 12L * 60L * 60L * 1000L // スペース最大寿命 12 時間

    const val ACTION_START_OR_UPDATE = "com.kamelio.app.action.SPACE_START_OR_UPDATE"
    const val ACTION_STOP = "com.kamelio.app.action.SPACE_STOP"
    const val ACTION_NOTIFY_MUTE = "com.kamelio.app.action.SPACE_NOTIFY_MUTE"
    const val ACTION_NOTIFY_LEAVE = "com.kamelio.app.action.SPACE_NOTIFY_LEAVE"

    const val EXTRA_TITLE = "title"
    const val EXTRA_SUBTITLE = "subtitle"
    const val EXTRA_MIC_ACTIVE = "mic_active"

    @Volatile
    var isSpaceActive: Boolean = false
      private set

    @Volatile
    var isMicActive: Boolean = false
      private set

    @Volatile
    private var isServiceRunning: Boolean = false

    @Volatile
    var onNotificationAction: ((String) -> Unit)? = null

    fun startOrUpdate(context: Context, title: String, subtitle: String, micActive: Boolean) {
      val appCtx = context.applicationContext
      val prevActive = isSpaceActive
      val prevMic = isMicActive
      isSpaceActive = true
      isMicActive = micActive
      val intent = Intent(appCtx, SpaceForegroundService::class.java).apply {
        action = ACTION_START_OR_UPDATE
        putExtra(EXTRA_TITLE, title.take(120))
        putExtra(EXTRA_SUBTITLE, subtitle.take(160))
        putExtra(EXTRA_MIC_ACTIVE, micActive)
      }
      try {
        ContextCompat.startForegroundService(appCtx, intent)
      } catch (e: Exception) {
        if (!isServiceRunning) {
          isSpaceActive = prevActive
          isMicActive = prevMic
        }
        Log.w(TAG, "Failed to start SpaceForegroundService: ${e.message}")
      }
    }

    fun stop(context: Context) {
      val appCtx = context.applicationContext
      isSpaceActive = false
      isMicActive = false
      isServiceRunning = false
      try {
        appCtx.stopService(Intent(appCtx, SpaceForegroundService::class.java))
      } catch (e: Exception) {
        Log.w(TAG, "Failed to stop SpaceForegroundService: ${e.message}")
      }
    }
  }

  private var wakeLock: PowerManager.WakeLock? = null
  private var audioFocusRequest: AudioFocusRequest? = null
  private var audioFocusForMic: Boolean? = null
  private var currentTitle: String = "音声スペース"
  private var currentSubtitle: String = "音声スペースに参加中"

  private val audioFocusListener = AudioManager.OnAudioFocusChangeListener {
    // フォーカス喪失時も WebRTC 接続自体は切断せず、OS 側の一時的な割り込みからの復帰を待つ。
  }

  override fun onBind(intent: Intent?): IBinder? = null

  override fun onCreate() {
    super.onCreate()
    ensureNotificationChannel()
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    when (intent?.action) {
      ACTION_STOP -> {
        cleanupAndStop()
        return START_NOT_STICKY
      }
      ACTION_NOTIFY_MUTE -> {
        val handler = onNotificationAction
        if (handler != null) {
          handler.invoke("mute")
        } else {
          // Activity が既に無い場合はメディア再生のみへ戻す。
          val notification = buildNotification(currentTitle, "音声スペースに参加中", false)
          if (!promoteForeground(notification, false)) cleanupAndStop()
        }
        return START_NOT_STICKY
      }
      ACTION_NOTIFY_LEAVE -> {
        val handler = onNotificationAction
        if (handler != null) {
          handler.invoke("leave")
        } else {
          // Activity 破棄済みでも通知とサービスが居座らないよう確実に停止する。
          cleanupAndStop()
        }
        return START_NOT_STICKY
      }
      ACTION_START_OR_UPDATE, null -> {
        val title = intent?.getStringExtra(EXTRA_TITLE)?.takeIf { it.isNotBlank() } ?: currentTitle
        val subtitle =
          intent?.getStringExtra(EXTRA_SUBTITLE)?.takeIf { it.isNotBlank() } ?: currentSubtitle
        val requestedMic = intent?.getBooleanExtra(EXTRA_MIC_ACTIVE, false) ?: false
        val hasMicPerm =
          ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED
        val micAllowed = requestedMic && hasMicPerm

        currentTitle = title
        currentSubtitle = subtitle
        isSpaceActive = true
        isMicActive = micAllowed

        val notification = buildNotification(title, subtitle, micAllowed)
        if (!promoteForeground(notification, micAllowed)) {
          cleanupAndStop()
          return START_NOT_STICKY
        }
        isServiceRunning = true
        acquireWakeLock()
        updateAudioFocus(micAllowed)
        return START_NOT_STICKY
      }
      else -> return START_NOT_STICKY
    }
  }

  private fun promoteForeground(notification: Notification, micAllowed: Boolean): Boolean {
    val baseType =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK
      } else {
        0
      }
    val desiredType =
      if (micAllowed && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        baseType or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
      } else {
        baseType
      }
    try {
      ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, desiredType)
      return true
    } catch (e: SecurityException) {
      // Android 14+ でアプリがバックグラウンドに回った直後の microphone FGS 昇格などは
      // SecurityException になり得る。クラッシュを避けて mediaPlayback のみへフォールバックする。
      Log.w(TAG, "startForeground(type=$desiredType) failed: ${e.message}")
      if (desiredType != baseType) {
        isMicActive = false
        val fallbackNotif = buildNotification(currentTitle, "音声スペースに参加中", false)
        return try {
          ServiceCompat.startForeground(this, NOTIFICATION_ID, fallbackNotif, baseType)
          true
        } catch (e2: Exception) {
          Log.w(TAG, "Fallback startForeground failed: ${e2.message}")
          false
        }
      }
      return false
    } catch (e: Exception) {
      Log.w(TAG, "startForeground failed: ${e.message}")
      return false
    }
  }

  private fun ensureNotificationChannel() {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
    val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
    if (nm.getNotificationChannel(CHANNEL_ID) != null) return
    val channel = NotificationChannel(
      CHANNEL_ID,
      "音声スペース",
      NotificationManager.IMPORTANCE_LOW,
    ).apply {
      description = "音声スペース参加中のバックグラウンド再生・マイク維持に使用します"
      setShowBadge(false)
      setSound(null, null)
      enableVibration(false)
      lockscreenVisibility = Notification.VISIBILITY_PUBLIC
    }
    nm.createNotificationChannel(channel)
  }

  private fun buildNotification(title: String, subtitle: String, micActive: Boolean): Notification {
    val openIntent = Intent(this, MainActivity::class.java).apply {
      flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
    }
    val openPending = PendingIntent.getActivity(
      this,
      1,
      openIntent,
      PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )

    val builder = NotificationCompat.Builder(this, CHANNEL_ID)
      .setSmallIcon(R.drawable.ic_stat_space)
      .setContentTitle(title)
      .setContentText(subtitle)
      .setContentIntent(openPending)
      .setOngoing(true)
      .setSilent(true)
      .setOnlyAlertOnce(true)
      .setCategory(
        if (micActive) NotificationCompat.CATEGORY_CALL else NotificationCompat.CATEGORY_SERVICE,
      )
      .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
      .setPriority(NotificationCompat.PRIORITY_LOW)
      .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)

    if (micActive) {
      val muteIntent = Intent(this, SpaceForegroundService::class.java).apply {
        action = ACTION_NOTIFY_MUTE
      }
      val mutePending = PendingIntent.getService(
        this,
        2,
        muteIntent,
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
      )
      builder.addAction(0, "ミュート", mutePending)
    }

    val leaveIntent = Intent(this, SpaceForegroundService::class.java).apply {
      action = ACTION_NOTIFY_LEAVE
    }
    val leavePending = PendingIntent.getService(
      this,
      3,
      leaveIntent,
      PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )
    builder.addAction(0, "退出", leavePending)

    return builder.build()
  }

  private fun acquireWakeLock() {
    val current = wakeLock
    if (current != null && current.isHeld) return
    val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
    val lock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "kamelio:space-audio").apply {
      setReferenceCounted(false)
    }
    try {
      lock.acquire(MAX_WAKELOCK_MS)
      wakeLock = lock
    } catch (e: Exception) {
      Log.w(TAG, "Failed to acquire wake lock: ${e.message}")
    }
  }

  private fun releaseWakeLock() {
    val current = wakeLock
    wakeLock = null
    if (current != null && current.isHeld) {
      try {
        current.release()
      } catch (_: Exception) {
        // 既に解放済みなら無視
      }
    }
  }

  private fun updateAudioFocus(forMic: Boolean) {
    if (audioFocusForMic == forMic) return
    releaseAudioFocus()
    val am = getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return
    try {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        val attrs = AudioAttributes.Builder()
          .setUsage(
            if (forMic) AudioAttributes.USAGE_VOICE_COMMUNICATION
            else AudioAttributes.USAGE_MEDIA,
          )
          .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
          .build()
        val req = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN)
          .setAudioAttributes(attrs)
          .setAcceptsDelayedFocusGain(true)
          .setOnAudioFocusChangeListener(audioFocusListener)
          .build()
        am.requestAudioFocus(req)
        audioFocusRequest = req
      } else {
        @Suppress("DEPRECATION")
        val stream =
          if (forMic) AudioManager.STREAM_VOICE_CALL else AudioManager.STREAM_MUSIC
        @Suppress("DEPRECATION")
        am.requestAudioFocus(audioFocusListener, stream, AudioManager.AUDIOFOCUS_GAIN)
      }
      audioFocusForMic = forMic
    } catch (e: Exception) {
      Log.w(TAG, "Failed to request audio focus: ${e.message}")
    }
  }

  private fun releaseAudioFocus() {
    val am = getSystemService(Context.AUDIO_SERVICE) as? AudioManager
    if (am != null) {
      try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
          audioFocusRequest?.let { am.abandonAudioFocusRequest(it) }
        } else {
          @Suppress("DEPRECATION")
          am.abandonAudioFocus(audioFocusListener)
        }
      } catch (_: Exception) {
        // 無視
      }
    }
    audioFocusRequest = null
    audioFocusForMic = null
  }

  private fun cleanupAndStop() {
    isSpaceActive = false
    isMicActive = false
    isServiceRunning = false
    releaseWakeLock()
    releaseAudioFocus()
    try {
      ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
    } catch (_: Exception) {
      // 無視
    }
    stopSelf()
  }

  override fun onTaskRemoved(rootIntent: Intent?) {
    cleanupAndStop()
    super.onTaskRemoved(rootIntent)
  }

  override fun onDestroy() {
    isSpaceActive = false
    isMicActive = false
    isServiceRunning = false
    releaseWakeLock()
    releaseAudioFocus()
    super.onDestroy()
  }
}
