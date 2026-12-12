package com.linkvyuh.app.launcher

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.net.Uri
import android.os.Build

data class BrowserApp(
    val packageName: String,
    val activityName: String,
    val label: String
)

sealed interface BrowserLaunchResult {
    data object Success : BrowserLaunchResult
    data class ChooseBrowser(val browsers: List<BrowserApp>, val uri: Uri) : BrowserLaunchResult
    data class Error(val message: String) : BrowserLaunchResult
}

/**
 * Handles launching external browsers for verified links safely.
 *
 * CRITICAL LOOP PREVENTION & RESOLUTION:
 * 1. Queries all external activities that can open web URLs, strictly excluding LINKVYUH.
 * 2. Launches the target browser using an explicit [Intent.setPackage], guaranteeing that
 *    LINKVYUH cannot intercept or re-launch itself.
 * 3. Does not use [Intent.createChooser] with ACTION_VIEW, which fails on modern Android
 *    systems with "No apps can perform this action".
 * 4. If multiple browsers exist and none is default, provides the list for a clean in-app selector.
 */
object BrowserLauncher {

    fun openInExternalBrowser(context: Context, uri: Uri): BrowserLaunchResult {
        val browsers = getInstalledBrowsers(context, uri)

        if (browsers.isEmpty()) {
            return BrowserLaunchResult.Error(
                "No external web browser was found on this device to handle this link."
            )
        }

        // 1. Check if the device has an explicit external default browser
        val defaultPkg = getDefaultBrowserPackage(context)
        val defaultBrowser = browsers.find { it.packageName == defaultPkg }

        if (defaultBrowser != null) {
            val launched = launchBrowser(context, uri, defaultBrowser.packageName)
            return if (launched) {
                BrowserLaunchResult.Success
            } else {
                BrowserLaunchResult.Error("Could not launch default browser (${defaultBrowser.label}).")
            }
        }

        // 2. If only one external browser is installed, launch it directly
        if (browsers.size == 1) {
            val launched = launchBrowser(context, uri, browsers.first().packageName)
            return if (launched) {
                BrowserLaunchResult.Success
            } else {
                BrowserLaunchResult.Error("Could not launch browser (${browsers.first().label}).")
            }
        }

        // 3. If multiple external browsers exist, let the user choose which one to open
        return BrowserLaunchResult.ChooseBrowser(browsers, uri)
    }

    /**
     * Directly launches a specific browser package.
     * Setting the package explicitly ensures LINKVYUH can never open itself.
     */
    fun launchBrowser(context: Context, uri: Uri, packageName: String): Boolean {
        return try {
            val intent = Intent(Intent.ACTION_VIEW, uri).apply {
                addCategory(Intent.CATEGORY_BROWSABLE)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
                setPackage(packageName)
            }
            context.startActivity(intent)
            true
        } catch (_: Exception) {
            false
        }
    }

    fun getInstalledBrowsers(context: Context, uri: Uri): List<BrowserApp> {
        val packageManager = context.packageManager
        val currentPackage = context.packageName
        val browserList = mutableListOf<BrowserApp>()
        val seenPackages = mutableSetOf<String>()

        // 1. Query activities that can handle the specific target URI
        val specificIntent = Intent(Intent.ACTION_VIEW, uri).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
        }
        val resolveFlags = PackageManager.MATCH_DEFAULT_ONLY
        val specificMatches = querySafe(packageManager, specificIntent, resolveFlags)

        for (info in specificMatches) {
            val pkg = info.activityInfo?.packageName ?: continue
            if (pkg != currentPackage && seenPackages.add(pkg)) {
                browserList.add(
                    BrowserApp(
                        packageName = pkg,
                        activityName = info.activityInfo.name,
                        label = info.loadLabel(packageManager).toString()
                    )
                )
            }
        }

        // 2. Query with generic HTTPS if specific URI matching found nothing
        if (browserList.isEmpty()) {
            val genericIntent = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")).apply {
                addCategory(Intent.CATEGORY_BROWSABLE)
            }
            val genericMatches = querySafe(packageManager, genericIntent, resolveFlags)
            for (info in genericMatches) {
                val pkg = info.activityInfo?.packageName ?: continue
                if (pkg != currentPackage && seenPackages.add(pkg)) {
                    browserList.add(
                        BrowserApp(
                            packageName = pkg,
                            activityName = info.activityInfo.name,
                            label = info.loadLabel(packageManager).toString()
                        )
                    )
                }
            }
        }

        // 3. Fallback check for major known browsers if queries returned empty
        if (browserList.isEmpty()) {
            val knownPackages = listOf(
                "com.android.chrome" to "Google Chrome",
                "com.sec.android.app.sbrowser" to "Samsung Internet",
                "org.mozilla.firefox" to "Firefox",
                "com.microsoft.emmx" to "Microsoft Edge",
                "com.brave.browser" to "Brave Browser",
                "com.opera.browser" to "Opera",
                "com.duckduckgo.mobile.android" to "DuckDuckGo",
                "com.mi.globalbrowser" to "Mi Browser",
                "com.vivo.browser" to "Vivo Browser",
                "com.heytap.browser" to "HeyTap Browser"
            )

            for ((pkg, defaultLabel) in knownPackages) {
                if (pkg != currentPackage && !seenPackages.contains(pkg)) {
                    try {
                        val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            packageManager.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
                        } else {
                            @Suppress("DEPRECATION")
                            packageManager.getPackageInfo(pkg, 0)
                        }
                        if (appInfo != null) {
                            seenPackages.add(pkg)
                            val resolvedLabel = try {
                                appInfo.applicationInfo?.loadLabel(packageManager)?.toString() ?: defaultLabel
                            } catch (_: Exception) {
                                defaultLabel
                            }
                            browserList.add(
                                BrowserApp(
                                    packageName = pkg,
                                    activityName = "",
                                    label = resolvedLabel
                                )
                            )
                        }
                    } catch (_: Exception) {
                        // Package not installed on this device
                    }
                }
            }
        }

        return browserList
    }

    private fun getDefaultBrowserPackage(context: Context): String? {
        val testIntent = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
        }
        val defaultResolve = context.packageManager.resolveActivity(testIntent, PackageManager.MATCH_DEFAULT_ONLY)
        val pkg = defaultResolve?.activityInfo?.packageName
        return if (pkg != null && pkg != context.packageName && pkg != "android") {
            pkg
        } else {
            null
        }
    }

    private fun querySafe(
        packageManager: PackageManager,
        intent: Intent,
        flags: Int
    ): List<ResolveInfo> {
        return try {
            packageManager.queryIntentActivities(intent, flags)
        } catch (_: Exception) {
            emptyList()
        }
    }
}
