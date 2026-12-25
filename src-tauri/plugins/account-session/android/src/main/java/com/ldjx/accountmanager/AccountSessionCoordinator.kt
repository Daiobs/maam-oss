package com.ldjx.accountmanager

import android.content.Context
import android.net.Uri
import app.tauri.plugin.Channel
import app.tauri.plugin.JSObject
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicLong

data class AndroidAccountSessionSpec(
    val providerId: String,
    val providerName: String,
    val uuid: String,
    val alias: String,
    val autoAlias: Boolean,
    val entryUrl: String,
    val allowedHosts: List<String>,
    val timezone: String? = null,
    val timezoneInitScript: String? = null,
    val proxyUrl: String? = null,
    val switchSeq: Long,
    val viewInstanceId: Long,
    val isColdStart: Boolean,
    val desktopBridgeScript: String? = null,
)

object AccountSessionCoordinator {
    private val lock = Any()
    private val localViewBump = AtomicLong(1_000_000L)

    private const val OAUTH_PREFS_NAME = "maam_oauth_prefs"
    private const val OAUTH_PENDING_URL_KEY = "pending_oauth_callback_url"
    private const val OAUTH_PENDING_TS_KEY = "pending_oauth_callback_ts"
    private const val OAUTH_TTL_MS = 10 * 60 * 1000L

    @Volatile
    private var pluginInitialized: Boolean = false
    private var eventChannel: Channel? = null
    private var pendingOAuthCallbackUrl: String? = null
    private var lastDeliveredOAuthUrl: String? = null
    private var lastDeliveredOAuthTs: Long = 0L
    private var latestSwitchSeq: Long = 0L
    private var activeSpec: AndroidAccountSessionSpec? = null
    private var committedSpec: AndroidAccountSessionSpec? = null
    private var activityRef: WeakReference<AccountWebActivity>? = null

    private fun savePendingOAuthPrefs(context: Context, url: String?) {
        val prefs = context.applicationContext.getSharedPreferences(OAUTH_PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().apply {
            if (url.isNullOrEmpty()) {
                remove(OAUTH_PENDING_URL_KEY)
                remove(OAUTH_PENDING_TS_KEY)
            } else {
                putString(OAUTH_PENDING_URL_KEY, url)
                putLong(OAUTH_PENDING_TS_KEY, System.currentTimeMillis())
            }
        }.apply()
    }

    private fun loadPendingOAuthPrefs(context: Context): String? {
        val prefs = context.applicationContext.getSharedPreferences(OAUTH_PREFS_NAME, Context.MODE_PRIVATE)
        val url = prefs.getString(OAUTH_PENDING_URL_KEY, null)?.trim()
        val ts = prefs.getLong(OAUTH_PENDING_TS_KEY, 0L)
        if (url.isNullOrEmpty() || (ts > 0L && System.currentTimeMillis() - ts > OAUTH_TTL_MS)) {
            savePendingOAuthPrefs(context, null)
            return null
        }
        return url
    }

    fun setEventChannel(context: Context, channel: Channel) {
        synchronized(lock) {
            pluginInitialized = true
            eventChannel = channel
        }
        flushPendingOAuthCallback(context)
    }

    fun flushPendingOAuthCallback(context: Context) {
        val ch: Channel
        val queuedUrl: String
        synchronized(lock) {
            ch = eventChannel ?: return
            val memUrl = pendingOAuthCallbackUrl
            pendingOAuthCallbackUrl = null
            val candidate = if (!memUrl.isNullOrEmpty()) memUrl else loadPendingOAuthPrefs(context)
            if (candidate.isNullOrEmpty()) return
            val now = System.currentTimeMillis()
            if (candidate == lastDeliveredOAuthUrl && now - lastDeliveredOAuthTs < 5_000L) {
                savePendingOAuthPrefs(context, null)
                return
            }
            queuedUrl = candidate
        }
        val sent = runCatching {
            ch.send(
                JSObject().apply {
                    put("kind", "oauthCallback")
                    put("url", queuedUrl)
                },
            )
        }.isSuccess
        if (sent) {
            synchronized(lock) {
                lastDeliveredOAuthUrl = queuedUrl
                lastDeliveredOAuthTs = System.currentTimeMillis()
            }
            savePendingOAuthPrefs(context, null)
        } else {
            synchronized(lock) {
                if (pendingOAuthCallbackUrl.isNullOrEmpty()) {
                    pendingOAuthCallbackUrl = queuedUrl
                }
            }
            savePendingOAuthPrefs(context, queuedUrl)
        }
    }

    fun attachActivity(activity: AccountWebActivity) {
        synchronized(lock) {
            activityRef = WeakReference(activity)
        }
    }

    fun detachActivity(activity: AccountWebActivity) {
        synchronized(lock) {
            if (activityRef?.get() === activity) {
                activityRef = null
            }
        }
    }

    fun beginSession(spec: AndroidAccountSessionSpec): AccountWebActivity? {
        synchronized(lock) {
            if (spec.switchSeq < latestSwitchSeq) return null
            latestSwitchSeq = spec.switchSeq
            activeSpec = spec
            return activityRef?.get()
        }
    }

    fun currentActiveSpec(): AndroidAccountSessionSpec? {
        synchronized(lock) {
            return activeSpec
        }
    }

    fun currentActivityIfMatching(switchSeq: Long): AccountWebActivity? {
        synchronized(lock) {
            val cur = activeSpec
            if (cur == null || latestSwitchSeq != switchSeq || cur.switchSeq != switchSeq) {
                return null
            }
            return activityRef?.get()
        }
    }

    fun recoverSpecOnActivityRecreate(): AndroidAccountSessionSpec? {
        synchronized(lock) {
            if (!pluginInitialized) {
                return null
            }
            val base = committedSpec ?: return null
            if (latestSwitchSeq != base.switchSeq) {
                emitRecreateRequestedLocked(latestSwitchSeq)
                return null
            }
            val refreshed = base.copy(viewInstanceId = localViewBump.incrementAndGet())
            activeSpec = refreshed
            committedSpec = refreshed
            return refreshed
        }
    }

    fun isCurrent(switchSeq: Long, viewInstanceId: Long): Boolean {
        synchronized(lock) {
            val cur = activeSpec ?: return false
            return latestSwitchSeq == switchSeq &&
                cur.switchSeq == switchSeq &&
                cur.viewInstanceId == viewInstanceId
        }
    }

    fun markCommittedAndReveal(switchSeq: Long, title: String) {
        val targetActivity: AccountWebActivity?
        val specSnapshot: AndroidAccountSessionSpec?
        synchronized(lock) {
            val cur = activeSpec
            if (cur == null || latestSwitchSeq != switchSeq || cur.switchSeq != switchSeq) {
                return
            }
            committedSpec = cur
            specSnapshot = cur
            targetActivity = activityRef?.get()
        }
        if (specSnapshot != null) {
            targetActivity?.revealCommittedSession(
                specSnapshot.switchSeq,
                specSnapshot.viewInstanceId,
                title,
            )
        }
    }

    fun invalidateAndClose(nextSeq: Long): AccountWebActivity? {
        synchronized(lock) {
            if (nextSeq < latestSwitchSeq) return null
            latestSwitchSeq = nextSeq
            activeSpec = null
            return activityRef?.get()
        }
    }

    fun isUuidActive(uuid: String): Boolean {
        synchronized(lock) {
            return activeSpec?.uuid == uuid
        }
    }

    fun hostMatchesAllowed(uri: Uri?, allowedHosts: List<String>): Boolean {
        if (uri == null || !uri.scheme.equals("https", ignoreCase = true)) {
            return false
        }
        val host = uri.host?.lowercase() ?: return false
        if (allowedHosts.any { it == "*" }) {
            return true
        }
        return allowedHosts.any { allowed ->
            val clean = allowed.lowercase()
            host == clean || host.endsWith(".$clean")
        }
    }

    fun isGoogleOAuthHost(uri: Uri?): Boolean {
        if (uri == null) return false
        val host = uri.host?.lowercase() ?: return false
        return host == "accounts.google.com" || host.endsWith(".accounts.google.com")
    }

    private fun safeSend(ch: Channel, obj: JSObject) {
        runCatching { ch.send(obj) }
    }

    fun emitPageCommitVisible(spec: AndroidAccountSessionSpec, url: String) {
        val ch = synchronized(lock) {
            if (!isCurrent(spec.switchSeq, spec.viewInstanceId)) return
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "pageCommitVisible")
            put("providerId", spec.providerId)
            put("uuid", spec.uuid)
            put("switchSeq", spec.switchSeq)
            put("viewInstanceId", spec.viewInstanceId)
            put("url", url)
        }
        safeSend(ch, obj)
    }

    fun emitIdentityDetected(
        spec: AndroidAccountSessionSpec,
        identity: String,
        avatarUrl: String?,
        quotaText: String?,
        quotaPercent: Int?,
        quotaDetailJson: String?,
    ) {
        val ch = synchronized(lock) {
            if (!isCurrent(spec.switchSeq, spec.viewInstanceId)) return
            if (identity.isNotEmpty() && activeSpec?.autoAlias == true) {
                activeSpec = activeSpec?.copy(autoAlias = false, alias = identity)
                committedSpec = committedSpec?.copy(autoAlias = false, alias = identity)
            }
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "identityDetected")
            put("providerId", spec.providerId)
            put("uuid", spec.uuid)
            put("switchSeq", spec.switchSeq)
            put("viewInstanceId", spec.viewInstanceId)
            put("identity", identity)
            if (!avatarUrl.isNullOrEmpty()) put("avatarUrl", avatarUrl)
            if (!quotaText.isNullOrEmpty()) put("quotaText", quotaText)
            if (quotaPercent != null) put("quotaPercent", quotaPercent)
            if (!quotaDetailJson.isNullOrEmpty()) put("quotaDetailJson", quotaDetailJson)
        }
        safeSend(ch, obj)
    }

    fun emitSessionFailed(switchSeq: Long, viewInstanceId: Long, reason: String) {
        val ch = synchronized(lock) {
            if (activeSpec?.switchSeq == switchSeq && activeSpec?.viewInstanceId == viewInstanceId) {
                activeSpec = null
            }
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "sessionFailed")
            put("switchSeq", switchSeq)
            put("viewInstanceId", viewInstanceId)
            put("reason", reason)
        }
        safeSend(ch, obj)
    }

    fun emitActivityClosed(switchSeq: Long, viewInstanceId: Long) {
        val ch = synchronized(lock) {
            if (activeSpec?.switchSeq == switchSeq && activeSpec?.viewInstanceId == viewInstanceId) {
                activeSpec = null
            }
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "activityClosed")
            put("switchSeq", switchSeq)
            put("viewInstanceId", viewInstanceId)
        }
        safeSend(ch, obj)
    }

    fun emitExternalAuthUnavailable(switchSeq: Long, viewInstanceId: Long, reason: String, url: String? = null) {
        val ch = synchronized(lock) {
            if (!isCurrent(switchSeq, viewInstanceId)) return
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "externalAuthUnavailable")
            put("switchSeq", switchSeq)
            put("viewInstanceId", viewInstanceId)
            put("reason", reason)
            if (!url.isNullOrEmpty()) put("url", url)
        }
        safeSend(ch, obj)
    }

    fun emitOAuthCallback(context: Context, url: String) {
        val trimmed = url.trim()
        if (trimmed.isEmpty()) return
        val ch = synchronized(lock) {
            val now = System.currentTimeMillis()
            if (trimmed == lastDeliveredOAuthUrl && now - lastDeliveredOAuthTs < 5_000L) {
                return
            }
            val existing = eventChannel
            if (existing == null) {
                pendingOAuthCallbackUrl = trimmed
                savePendingOAuthPrefs(context, trimmed)
            }
            existing
        } ?: return
        val sent = runCatching {
            ch.send(
                JSObject().apply {
                    put("kind", "oauthCallback")
                    put("url", trimmed)
                },
            )
        }.isSuccess
        if (sent) {
            synchronized(lock) {
                lastDeliveredOAuthUrl = trimmed
                lastDeliveredOAuthTs = System.currentTimeMillis()
                if (pendingOAuthCallbackUrl == trimmed) {
                    pendingOAuthCallbackUrl = null
                }
            }
            savePendingOAuthPrefs(context, null)
        } else {
            synchronized(lock) {
                pendingOAuthCallbackUrl = trimmed
            }
            savePendingOAuthPrefs(context, trimmed)
        }
    }

    private fun emitRecreateRequestedLocked(previousSwitchSeq: Long) {
        val ch = eventChannel ?: return
        val obj = JSObject().apply {
            put("kind", "recreateRequested")
            put("previousSwitchSeq", previousSwitchSeq)
        }
        safeSend(ch, obj)
    }

    fun emitUpdateProgress(
        stage: String,
        downloaded: Long,
        total: Long?,
        percent: Int?,
        message: String,
    ) {
        val ch = synchronized(lock) { eventChannel } ?: return
        val obj = JSObject().apply {
            put("kind", "updateProgress")
            put("stage", stage)
            put("downloaded", downloaded)
            if (total != null) put("total", total)
            if (percent != null) put("percent", percent)
            put("message", message)
        }
        safeSend(ch, obj)
    }

    fun emitSessionLoggedOut(spec: AndroidAccountSessionSpec) {
        val ch = synchronized(lock) {
            if (!isCurrent(spec.switchSeq, spec.viewInstanceId)) return
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "sessionLoggedOut")
            put("providerId", spec.providerId)
            put("uuid", spec.uuid)
            put("switchSeq", spec.switchSeq)
            put("viewInstanceId", spec.viewInstanceId)
        }
        safeSend(ch, obj)
    }

    fun emitDesktopActionRequested(
        spec: AndroidAccountSessionSpec,
        requestId: String,
        rawJson: String,
        approvedByUser: Boolean,
    ) {
        val ch = synchronized(lock) {
            if (!isCurrent(spec.switchSeq, spec.viewInstanceId)) return
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "desktopActionRequested")
            put("switchSeq", spec.switchSeq)
            put("viewInstanceId", spec.viewInstanceId)
            put("requestId", requestId)
            put("rawJson", rawJson)
            put("approvedByUser", approvedByUser)
        }
        safeSend(ch, obj)
    }

    fun emitBypassNetworkChanged(networkHandle: String, vpnActive: Boolean) {
        val ch = synchronized(lock) { eventChannel } ?: return
        val obj = JSObject().apply {
            put("kind", "bypassNetworkChanged")
            put("networkHandle", networkHandle)
            put("vpnActive", vpnActive)
        }
        safeSend(ch, obj)
    }
}
