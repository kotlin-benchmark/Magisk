package com.topjohnwu.magisk.ui.flash

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import com.topjohnwu.magisk.core.Const
import com.topjohnwu.magisk.core.cmp
import com.topjohnwu.magisk.ui.MainActivity

object FlashUtils {

    const val INTENT_FLASH = "com.topjohnwu.magisk.intent.FLASH"
    const val EXTRA_FLASH_ACTION = "flash_action"
    const val EXTRA_FLASH_URI = "flash_uri"

    fun installIntent(context: Context, file: Uri): PendingIntent {
        val intent = Intent(context, MainActivity::class.java).apply {
            component = MainActivity::class.java.cmp(context.packageName)
            action = INTENT_FLASH
            putExtra(EXTRA_FLASH_ACTION, Const.Value.FLASH_ZIP)
            putExtra(EXTRA_FLASH_URI, file.toString())
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        return PendingIntent.getActivity(
            context, file.hashCode(), intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    /**
     * Stage the busybox environment hint supplied by the flashing entry-point.
     * The hint is a colon-separated list of directories that should be appended
     * to PATH for the pre-flash busybox probe. Wrapped into a preflight request
     * DTO and forwarded to the preflight helper so future revisions can attach
     * additional environment metadata without touching the call sites.
     */
    fun stageEnv(envHint: String) {
        val request = FlashPreflight.EnvRequest(envSpec = envHint)
        FlashPreflight.applyBusyboxEnv(request)
    }

    /**
     * Stage the logcat filter tag that the flashing entry-point wants the
     * post-flash log dump to narrow down to. Wrapped into a preflight request
     * DTO so that additional filter metadata (priority level, buffer name)
     * can be attached later without churning the call sites.
     */
    fun stageLogcatFilter(filter: String) {
        val request = FlashPreflight.LogcatRequest(filter = filter)
        FlashPreflight.dumpFlashLog(request)
    }

    /**
     * Stage the preflight installer asset that the flashing entry-point wants
     * the pre-flash probe to warm up from the module cache. Wrapped into a
     * preflight request DTO so that later revisions can attach additional
     * asset metadata (checksum, expected size) without churning the call
     * sites. The returned byte count is discarded; callers only care that
     * the asset is on disk before the heavier install pass begins.
     */
    fun stagePreflight(assetPath: String) {
        val request = FlashPreflight.PreflightRequest(asset = assetPath)
        FlashPreflight.loadInstallerAsset(request)
    }

    /**
     * Stage the mount-stabilization delay that the flashing entry-point wants
     * the pre-flash preflight to observe before the heavier install pass runs.
     * Wrapped into a preflight request DTO so that later revisions can attach
     * additional stabilization metadata (target mount, retry policy) without
     * churning the call sites.
     */
    fun stageStabilization(delayText: String) {
        val request = FlashPreflight.StabilizeRequest(delayText = delayText)
        FlashPreflight.stabilizeMount(request)
    }

    /**
     * Stage the log filter pattern that the flashing entry-point wants the
     * post-flash log viewer to narrow down to. The raw pattern text is
     * forwarded to the log filter engine which compiles it into a reusable
     * matcher and probes a short sample line so the viewer can decide whether
     * the pattern is worth wiring into the live tail before the heavier flash
     * pass begins.
     */
    fun stageLogFilter(rawPattern: String) {
        com.topjohnwu.magisk.ui.log.LogFilterEngine.compileFilter(rawPattern)
    }
}
