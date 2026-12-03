package dev.t4xsuite.proxy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import dev.t4xsuite.ui.ProxyActivity
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap

/** Explicit-consent, selected-app IPv4-only VPN. */
class T4xVpnService : VpnService() {
    private val main = android.os.Handler(android.os.Looper.getMainLooper())
    @Volatile private var active = false
    private var shuttingDown = false
    @Volatile private var tunInterface: ParcelFileDescriptor? = null
    @Volatile private var packetEngine: TunPacketEngine? = null
    @Volatile private var input: FileInputStream? = null
    @Volatile private var output: FileOutputStream? = null
    private val packetWriteLock = Any()
    private val bridges = ConcurrentHashMap<Long, TransparentProxyBridge>()
    @Volatile private var nioLoop: VpnNioEventLoop? = null
    private var foregroundStarted = false

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            shutdownVpn()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_STOP_VPN) {
            ProxyRuntime.stopProxy(this)
            stopSelf()
            return START_NOT_STICKY
        }
        if (active) return START_NOT_STICKY
        if (shuttingDown) { stopSelf(); return START_NOT_STICKY }
        if (intent?.action != ACTION_START) return START_NOT_STICKY
        try {
            // The manifest declares specialUse and its required subtype for this FGS.
            startForegroundIfNeeded()
            startTunnel()
            return START_NOT_STICKY
        } catch (failure: Throwable) {
            ProxyRuntime.vpnStartFailed(failure)
            ProxyRuntime.stopProxy(this)
            stopForegroundCompat()
            stopSelfResult(startId)
            return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        ProxyRuntime.stopProxy(this)
        stopSelf()
        super.onRevoke()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        ProxyRuntime.stopProxy(this)
        stopSelf()
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        shutdownVpn()
        super.onDestroy()
    }

    /** Close the actual TUN now, not later in Android's asynchronous onDestroy callback. */
    @Synchronized
    fun shutdownVpn() {
        if (shuttingDown) return
        shuttingDown = true
        ProxyRuntime.isVpnRunning = false
        ProxyRuntime.socketProtector = null
        active = false
        main.removeCallbacksAndMessages(null)
        runCatching { packetEngine?.close() }
        packetEngine = null
        bridges.values.toList().forEach { it.close() }
        bridges.clear()
        nioLoop?.close() // Wakes select; its owner closes every channel without UI-thread joins.
        nioLoop = null
        runCatching { tunInterface?.close() }
        tunInterface = null
        runCatching { input?.close() }; input = null
        runCatching { output?.close() }; output = null
        ProxyRuntime.detachVpnService(this)
        if (activeInstance === this) activeInstance = null
        stopForegroundCompat()
        stopSelf()
    }

    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)

    override fun protect(socket: java.net.Socket): Boolean {
        if (socket.channel == null && !socket.isBound && !socket.isConnected && !socket.isClosed) {
            runCatching { socket.bind(java.net.InetSocketAddress(0)) }
        }
        val protected = super.protect(socket)
        if (!protected) {
            android.util.Log.w("T4xVpn", "protect(Socket) failed channel=${socket.channel != null} bound=${socket.isBound}")
        }
        return protected
    }

    @Synchronized
    private fun startTunnel() {
        check(!shuttingDown) { "VPN is stopping" }
        val runtime = ProxyRuntime.get(applicationContext)
        check(runtime.running) { "The local proxy must be active before the VPN starts" }
        val selected = AppScopeStore.get(applicationContext).selectedPackages
            .filter { it.isNotBlank() && it != packageName }.toSortedSet()
        check(selected.isNotEmpty()) { "Select at least one target app" }

        val connectivity = getSystemService(ConnectivityManager::class.java)
        val underlying = connectivity.activeNetwork
        val builder = Builder()
            .setSession("T4X-SUITE selected-app capture")
            .setMtu(MTU)
            .addAddress(VPN_IPV4, 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(VPN_DNS)
            .setBlocking(true)
        if (underlying != null) builder.setUnderlyingNetworks(arrayOf(underlying))
        var allowedCount = 0
        selected.forEach { app ->
            try { builder.addAllowedApplication(app); allowedCount++ }
            catch (_: android.content.pm.PackageManager.NameNotFoundException) { /* Stale selection: don't widen scope. */ }
        }
        check(allowedCount > 0) { "None of the selected apps is currently installed" }
        val descriptor = builder.establish() ?: throw java.io.IOException("VPN permission or interface unavailable")
        tunInterface = descriptor
        input = FileInputStream(descriptor.fileDescriptor)
        output = FileOutputStream(descriptor.fileDescriptor)
        val eventLoop = VpnNioEventLoop(
            protectDatagram = ::protect,
            udpResponse = { id, bytes -> packetEngine?.sendUdpResponse(id, bytes); Unit },
            maintenance = { packetEngine?.tick(); Unit },
            fatalError = { if (active) main.post { ProxyRuntime.stopProxy(this) }; Unit }
        )
        nioLoop = eventLoop
        val engine = TunPacketEngine(object : TunPacketEngine.Listener {
            override fun writePacket(packet: ByteArray) {
                synchronized(packetWriteLock) {
                    val stream = output ?: return
                    runCatching { stream.write(packet); stream.flush() }
                }
            }

            override fun openTcp(flowId: Long, destinationAddress: String, destinationPort: Int) {
                val bridge = TransparentProxyBridge(runtime.port, destinationAddress, destinationPort, ::protect,
                    object : TransparentProxyBridge.Callbacks {
                        override fun connected() = Unit
                        override fun serverData(data: ByteArray) {
                            if (packetEngine?.sendTcpData(flowId, data) == false) bridges.remove(flowId)?.close()
                        }
                        override fun serverEof() { packetEngine?.finishTcp(flowId) }
                        override fun failed() { packetEngine?.failTcp(flowId) }
                        override fun readAllowance() = packetEngine?.tcpReadAllowance(flowId) ?: 0
                        override fun clientBytesWritten(count: Int) { packetEngine?.tcpBytesWritten(flowId, count) }
                    }, eventLoop, { ip -> packetEngine?.fakeDns?.resolve(ip) },
                    onFailureDiagnostic = { detail -> android.util.Log.w("T4xVpn", detail) })
                bridges[flowId] = bridge
                bridge.start()
            }

            override fun tcpData(flowId: Long, data: ByteArray) {
                if (bridges[flowId]?.clientData(data) == false) {
                    bridges.remove(flowId)?.close()
                    packetEngine?.failTcp(flowId)
                }
            }
            override fun tcpHalfClosed(flowId: Long) { bridges[flowId]?.clientHalfClose() }
            override fun closeTcp(flowId: Long) { bridges.remove(flowId)?.close() }
            override fun tcpWindowChanged(flowId: Long) { bridges[flowId]?.windowChanged() }

            override fun udpPacket(flowId: Long, destinationAddress: String, destinationPort: Int, data: ByteArray) {
                eventLoop.udpPacket(flowId, destinationAddress, destinationPort, data)
            }

            override fun closeUdp(flowId: Long) { eventLoop.closeUdp(flowId) }
        })
        packetEngine = engine
        active = true
        ProxyRuntime.attachVpnService(this)
        val packetInput = requireNotNull(input)
        Thread({
            val buffer = ByteArray(65_535)
            try {
                while (active) {
                    val count = packetInput.read(buffer)
                    if (count < 0) break
                    if (count == 0) { Thread.sleep(5L); continue }
                    engine.process(buffer, count)
                }
                if (active) main.post { ProxyRuntime.stopProxy(this) }
            } catch (_: Exception) {
                if (active) main.post { ProxyRuntime.stopProxy(this) }
            }
        }, "t4xsuite-tun-reader").apply { isDaemon = true; start() }
        ProxyRuntime.notifyChanged()
        updateNotification()
    }

    private fun startForegroundIfNeeded() {
        if (foregroundStarted) return
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= 34)
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(NOTIFICATION_ID, notification)
        foregroundStarted = true
    }

    private fun updateNotification() {
        if (!foregroundStarted) return
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification())
    }

    private fun buildNotification(): Notification {
        val open = Intent(this, ProxyActivity::class.java).putExtra(ProxyActivity.EXTRA_ROUTE, ProxyActivity.ROUTE_PROXY)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val openPending = PendingIntent.getActivity(this, 4201, open, pendingFlags())
        val stop = PendingIntent.getService(this, 4202,
            Intent(this, T4xVpnService::class.java).setAction(ACTION_STOP_VPN), pendingFlags())
        val icon = resources.getIdentifier("ic_t4xsuite", "drawable", packageName)
        val actionIcon = resources.getIdentifier("ic_liquid_pause", "drawable", packageName)
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(icon)
            .setContentTitle("T4X-SUITE selected-app VPN")
            .setContentText("IPv4 TCP/UDP capture is active")
            .setContentIntent(openPending)
            .addAction(Notification.Action.Builder(Icon.createWithResource(this, actionIcon), "Stop", stop).build())
            .setOngoing(true).setCategory(Notification.CATEGORY_SERVICE).setOnlyAlertOnce(true).build()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "T4X-SUITE VPN", NotificationManager.IMPORTANCE_LOW).apply {
                description = "Explicit selected-app VPN capture status"
                setSound(null, null); enableVibration(false); setShowBadge(false)
            })
    }

    private fun stopForegroundCompat() {
        if (!foregroundStarted) return
        if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE) else @Suppress("DEPRECATION") stopForeground(true)
        foregroundStarted = false
    }

    private fun pendingFlags() = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE

    companion object {
        @Volatile var activeInstance: T4xVpnService? = null
        const val ACTION_START = "dev.t4xsuite.proxy.action.START_VPN"
        const val ACTION_STOP = "dev.t4xsuite.proxy.action.STOP_VPN_ONLY"
        const val ACTION_STOP_VPN = "dev.t4xsuite.proxy.action.STOP_VPN"
        const val NOTIFICATION_ID = 0x5459
        private const val CHANNEL_ID = "t4xsuite_vpn"
        private const val VPN_IPV4 = "10.215.173.1"
        private const val VPN_DNS = "10.215.173.2"
        private const val MTU = 1500
    }
}
