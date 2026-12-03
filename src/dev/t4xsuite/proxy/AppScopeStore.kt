package dev.t4xsuite.proxy

import android.content.Context
import android.content.pm.ApplicationInfo
import android.graphics.drawable.Drawable
import java.util.Locale

enum class CaptureMode { IN_APP_BROWSER, EXTERNAL_VPN }

/** App-private scope preferences only. This store never configures routing or starts capture. */
class AppScopeStore private constructor(context: Context) {
    private val app = context.applicationContext
    private val preferences = app.getSharedPreferences("t4x_vpn_scope", Context.MODE_PRIVATE)
    private val lock = Any()
    private var mode = runCatching {
        CaptureMode.valueOf(preferences.getString("capture_mode", null) ?: "IN_APP_BROWSER")
    }.getOrDefault(CaptureMode.IN_APP_BROWSER)
    private var packages = preferences.getStringSet("target_packages", emptySet())!!.toSet()

    var captureMode: CaptureMode
        get() = synchronized(lock) { mode }
        set(value) = synchronized(lock) {
            preferences.edit().putString("capture_mode", value.name).apply()
            mode = value
        }

    var selectedPackages: Set<String>
        get() = synchronized(lock) { packages.toSet() }
        set(value) = synchronized(lock) {
            val owned = value.filter { it.isNotBlank() && it != app.packageName }.toSet()
            preferences.edit().putStringSet("target_packages", owned.toSet()).apply()
            packages = owned
        }

    data class InstalledApp(
        val packageName: String,
        val label: String,
        val icon: Drawable?,
        val isSystem: Boolean,
        val isBrowser: Boolean
    )

    /** Call on a worker: visibility is limited to launchable apps, not all device packages. */
    fun installedApps(includeSystemApps: Boolean = false): List<InstalledApp> {
        val pm = app.packageManager
        return pm.getInstalledApplications(0).mapNotNull { info ->
            if (Thread.currentThread().isInterrupted) throw InterruptedException()
            val pkg = info.packageName
            val browser = pkg in KNOWN_BROWSERS
            val system = info.flags and ApplicationInfo.FLAG_SYSTEM != 0
            if (pkg == app.packageName || (!includeSystemApps && system && !browser)) return@mapNotNull null
            // Packages can disappear while discovery is running. Skip only that entry.
            runCatching {
                if (pm.getLaunchIntentForPackage(pkg) == null) null
                else InstalledApp(pkg, pm.getApplicationLabel(info).toString(),
                    runCatching { pm.getApplicationIcon(info) }.getOrNull(), system, browser)
            }.getOrNull()
        }.sortedWith(compareBy<InstalledApp> { if (it.isBrowser) 0 else 1 }
            .thenBy { it.label.lowercase(Locale.ROOT) }.thenBy { it.packageName })
    }

    companion object {
        val KNOWN_BROWSERS: Set<String> = java.util.Collections.unmodifiableSet(linkedSetOf(
            "com.brave.browser", "com.android.chrome", "org.mozilla.firefox",
            "com.kiwibrowser.browser", "com.opera.browser", "com.microsoft.emmx"
        ))
        @Volatile private var instance: AppScopeStore? = null

        fun get(context: Context): AppScopeStore = instance ?: synchronized(this) {
            instance ?: AppScopeStore(context).also { instance = it }
        }
    }
}
