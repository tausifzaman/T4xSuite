package dev.t4xsuite.proxy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.os.Build
import android.os.IBinder
import dev.t4xsuite.ui.ProxyActivity

/** Foreground owner for the process-scoped loopback proxy. */
class T4xProxyService : Service() {
    private val main = android.os.Handler(android.os.Looper.getMainLooper())
    private var foregroundStarted = false

    override fun onCreate() {
        super.onCreate()
        synchronized(lock) { instance = this }
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        try {
            // A foreground-service start must be promoted immediately on every command.
            startForegroundNow()
            updateNotification()
            if (intent?.action == ACTION_STOP_PROXY) {
                ProxyRuntime.stopProxy(this)
                stopSelfResult(startId)
                return START_NOT_STICKY
            }
        } catch (failure: Throwable) {
            ProxyRuntime.recordError(failure)
            ProxyRuntime.stopProxy(this)
            stopSelfResult(startId)
            return START_NOT_STICKY
        }
        return START_NOT_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        ProxyRuntime.stopProxy(this)
        stopSelf()
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        main.removeCallbacksAndMessages(null)
        synchronized(lock) {
            if (instance === this) instance = null
        }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startForegroundNow() {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        foregroundStarted = true
    }

    private fun updateNotification() {
        if (!foregroundStarted) return
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification())
    }

    private fun buildNotification(): Notification {
        val runtime = ProxyRuntime.get(applicationContext)
        val requests = runtime.pending()
        val responses = runtime.pendingResponses()
        val paused = requests.size + responses.size
        val endpoint = if (runtime.running) "127.0.0.1:${runtime.port}" else "Proxy stopped"
        val summary = "$endpoint · $paused paused"
        val details = "$endpoint\nPaused: ${requests.size} request(s), ${responses.size} response(s)\n" +
            "HTTPS inspection: ${if (runtime.tlsInspection) "On" else "Off"}"
        val appIcon = resources.getIdentifier("ic_t4xsuite", "drawable", packageName)
        val pauseIcon = resources.getIdentifier("ic_liquid_pause", "drawable", packageName)
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(appIcon)
            .setContentTitle("T4X-SUITE local proxy")
            .setContentText(summary)
            .setStyle(Notification.BigTextStyle().bigText(details))
            .setContentIntent(contentIntent())
            .addAction(Notification.Action.Builder(
                Icon.createWithResource(this, pauseIcon),
                "Stop", stopIntent()).build())
            .setOngoing(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setOnlyAlertOnce(true)
            .build()
    }

    private fun contentIntent(): PendingIntent {
        val intent = Intent(this, ProxyActivity::class.java)
            .putExtra(ProxyActivity.EXTRA_ROUTE, ProxyActivity.ROUTE_PROXY)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        return PendingIntent.getActivity(this, CONTENT_REQUEST, intent, pendingIntentFlags())
    }

    private fun stopIntent(): PendingIntent {
        val intent = Intent(this, T4xProxyService::class.java).setAction(ACTION_STOP_PROXY)
        return PendingIntent.getService(this, STOP_REQUEST, intent, pendingIntentFlags())
    }

    private fun pendingIntentFlags() = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        val channel = NotificationChannel(CHANNEL_ID, "T4X-SUITE proxy", NotificationManager.IMPORTANCE_LOW).apply {
            description = "Local loopback proxy status and controls"
            setSound(null, null)
            enableVibration(false)
            setShowBadge(false)
        }
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    companion object {
        const val ACTION_STOP_PROXY = "dev.t4xsuite.proxy.action.STOP_PROXY"
        const val NOTIFICATION_ID = 0x5458
        private const val CHANNEL_ID = "t4xsuite_proxy"
        private const val CONTENT_REQUEST = 4101
        private const val STOP_REQUEST = 4102
        private val lock = Any()
        private var instance: T4xProxyService? = null

        internal fun requestNotificationUpdate() {
            val service = synchronized(lock) { instance } ?: return
            service.main.post { service.updateNotification() }
        }
    }
}
