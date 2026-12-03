package dev.t4xsuite.proxy

import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.net.VpnService
import java.net.Socket
import java.io.File
import java.util.concurrent.CopyOnWriteArraySet

/** Process-scoped owner for the explicit, loopback-only proxy session. */
object ProxyRuntime : LocalProxy.Listener {
    private const val NOTIFICATION_THROTTLE_MS = 250L

    private val runtimeLock = Any()
    private val listeners = CopyOnWriteArraySet<LocalProxy.Listener>()
    private val notificationLock = Any()
    private val notificationHandler = Handler(Looper.getMainLooper())
    private var notificationScheduled = false
    private var lastNotificationAt = 0L
    private var applicationContext: Context? = null
    @Volatile private var localProxy: LocalProxy? = null
    @Volatile private var vpnOwner: VpnService? = null
    @Volatile var isVpnRunning = false
        internal set
    @Volatile var socketProtector: ((Socket) -> Boolean)? = null
        internal set(value) {
            field = value
            localProxy?.setSocketProtector(value)
        }
    @Volatile private var vpnStartingFlag = false
    @Volatile var lastError: String? = null
        private set

    private val notificationUpdate = Runnable {
        val shouldUpdate = synchronized(notificationLock) {
            notificationScheduled = false
            if (localProxy?.running == true) {
                lastNotificationAt = SystemClock.uptimeMillis()
                true
            } else false
        }
        if (shouldUpdate) T4xProxyService.requestNotificationUpdate()
    }

    /** Initializes the singleton lazily and returns the process-scoped runtime. */
    fun get(context: Context): ProxyRuntime {
        synchronized(runtimeLock) {
            val app = context.applicationContext
            applicationContext = app
            if (localProxy == null) {
                localProxy = LocalProxy(this, File(app.cacheDir, "t4x_history_spool"))
            }
        }
        return this
    }

    fun addListener(listener: LocalProxy.Listener) {
        listeners.add(listener)
    }

    fun removeListener(listener: LocalProxy.Listener) {
        listeners.remove(listener)
    }

    @Synchronized
    fun startProxy(context: Context, inspectionCa: CertificateAuthorityCore.Identity?) {
        val app = context.applicationContext
        get(app)
        val proxy = requireNotNull(localProxy)
        var startedHere = false
        lastError = null
        try {
            if (!proxy.running) {
                proxy.start(inspectionCa)
                startedHere = true
            }
            val serviceIntent = Intent(app, T4xProxyService::class.java)
            if (android.os.Build.VERSION.SDK_INT >= 26) app.startForegroundService(serviceIntent)
            else app.startService(serviceIntent)
            notifyChanged()
        } catch (failure: Throwable) {
            if (startedHere) proxy.stop()
            recordError(failure)
            throw failure
        }
    }

    @Synchronized
    fun stopProxy(context: Context) {
        get(context.applicationContext)
        localProxy?.stop()
        stopVpn(context)
        synchronized(notificationLock) {
            notificationScheduled = false
            lastNotificationAt = 0L
            notificationHandler.removeCallbacks(notificationUpdate)
        }
        context.applicationContext.stopService(Intent(context.applicationContext, T4xProxyService::class.java))
        notifyChanged()
    }

    @Synchronized
    fun stopVpn(context: Context) {
        val app = context.applicationContext
        T4xVpnService.activeInstance?.shutdownVpn()
        socketProtector = null
        vpnOwner = null
        isVpnRunning = false
        vpnStartingFlag = false
        val stop = Intent(app, T4xVpnService::class.java).setAction(T4xVpnService.ACTION_STOP)
        // Also cancel a queued start whose service has not reached onCreate yet.
        runCatching { app.startService(stop) }
        app.stopService(stop)
        notifyChanged()
    }

    private val proxy: LocalProxy
        get() = requireNotNull(localProxy) { "ProxyRuntime has not been initialized" }

    val running: Boolean get() = proxy.running
    val vpnRunning: Boolean get() = isVpnRunning
    val vpnStarting: Boolean get() = vpnStartingFlag
    val port: Int get() = proxy.port
    val interceptHttp: Boolean get() = proxy.interceptHttp
    val interceptResponses: Boolean get() = proxy.interceptResponses
    val tlsInspection: Boolean get() = proxy.tlsInspection
    val historyGeneration: Long get() = proxy.historyGeneration

    fun setIntercept(enabled: Boolean) = proxy.setIntercept(enabled)
    fun setInterceptResponses(enabled: Boolean) = proxy.setInterceptResponses(enabled)
    fun setTlsInspection(enabled: Boolean, ca: CertificateAuthorityCore.Identity? = null) {
        if (ca == null) proxy.setTlsInspection(enabled)
        else proxy.setTlsInspection(enabled, ca)
    }

    fun history(): List<ProxyExchange> = proxy.history()
    fun historyExchange(id: Long): ProxyExchange? = proxy.historyExchange(id)
    fun historyBytes(): Long = proxy.historyBytes()
    fun restoreHistory(newestFirst: List<ProxyExchange>, expectedGeneration: Long): Int? =
        proxy.restoreHistory(newestFirst, expectedGeneration)
    fun clearHistory() = proxy.clearHistory()
    fun pending(): List<InterceptedRequest> = proxy.pending()
    fun pendingResponses(): List<InterceptedResponse> = proxy.pendingResponses()
    fun materialize(row: ProxyExchange): ProxyExchange = proxy.materialize(row)
    fun loadBody(ref: HistoryBodyRef): ByteArray = proxy.loadBody(ref)

    @Synchronized
    fun startVpn(context: Context) {
        val app = context.applicationContext
        get(app)
        vpnStartingFlag = true
        isVpnRunning = false
        lastError = null
        notifyChanged()
        try {
            val intent = Intent(app, T4xVpnService::class.java).setAction(T4xVpnService.ACTION_START)
            app.startService(intent)
        } catch (failure: Throwable) {
            vpnStartingFlag = false
            recordError(failure)
            throw failure
        }
    }

    internal fun attachVpnService(service: VpnService) {
        get(service.applicationContext)
        vpnOwner = service
        socketProtector = { socket: Socket -> service.protect(socket) }
        vpnStartingFlag = false
        isVpnRunning = true
        lastError = null
        notifyChanged()
    }

    internal fun detachVpnService(service: VpnService) {
        if (vpnOwner === service) {
            vpnOwner = null
            socketProtector = null
            isVpnRunning = false
            vpnStartingFlag = false
            notifyChanged()
        }
    }

    internal fun vpnStartFailed(failure: Throwable) {
        vpnStartingFlag = false
        isVpnRunning = false
        recordError(failure)
    }

    internal fun recordError(failure: Throwable) {
        lastError = failure.message?.takeIf { it.isNotBlank() } ?: failure.toString()
        notifyChanged()
    }

    fun notifyChanged() {
        changed()
    }

    override fun changed() {
        listeners.forEach { listener -> runCatching { listener.changed() } }
        scheduleNotificationUpdate()
    }

    override fun waiting(request: InterceptedRequest) {
        listeners.forEach { listener -> runCatching { listener.waiting(request) } }
        scheduleNotificationUpdate()
    }

    override fun waiting(response: InterceptedResponse) {
        listeners.forEach { listener -> runCatching { listener.waiting(response) } }
        scheduleNotificationUpdate()
    }

    private fun scheduleNotificationUpdate() {
        if (localProxy?.running != true) return
        synchronized(notificationLock) {
            if (notificationScheduled || localProxy?.running != true) return
            val now = SystemClock.uptimeMillis()
            val delay = if (lastNotificationAt == 0L) 0L else
                (NOTIFICATION_THROTTLE_MS - (now - lastNotificationAt)).coerceAtLeast(0L)
            notificationScheduled = true
            notificationHandler.postDelayed(notificationUpdate, delay)
        }
    }
}
