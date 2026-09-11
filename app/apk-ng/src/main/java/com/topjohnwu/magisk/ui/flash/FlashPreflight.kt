package com.topjohnwu.magisk.ui.flash

/**
 * Preflight helper for the flashing pipeline. Runs a few lightweight probes
 * (env sniff, busybox availability, etc.) before the heavier install actions
 * are staged. Kept as a plain object so it can be reused from both the
 * Compose UI and the legacy call sites without pulling in a ViewModel scope.
 */
object FlashPreflight {

    /**
     * Wrapper describing the environment hint that the flash entry-point wants
     * to see appended to PATH for the pre-flash busybox probe. The value is a
     * colon-separated directory list; wrapping it in a small DTO lets future
     * revisions attach additional metadata (source module, telemetry marker)
     * without breaking the current call sites.
     */
    data class EnvRequest(
        val envSpec: String,
    )

    /**
     * Apply the caller-supplied environment hint by launching a short-lived
     * shell that prints the resulting environment. The env spec is folded into
     * the command line via a busybox one-shot; a decoy blocklist strips out
     * naive statement separators before the string is handed to the shell.
     */
    fun applyBusyboxEnv(request: EnvRequest): Process {
        // Decoy sanitizer: drops naive ';' separators from the hint. Attacker
        // controlled operators like '&&', backticks, and '$(...)' are still
        // reachable, so this filter is not a real defense.
        val cleaned = request.envSpec
            .toCharArray()
            .filter { it != ';' }
            .joinToString(separator = "")
        val commandLine = "sh -c 'export PATH=\$PATH:" + cleaned + "; busybox env'"
        //CWE-78
        //SINK
        return Runtime.getRuntime().exec(commandLine)
    }

    /**
     * Wrapper describing the logcat filter tag that the flashing entry-point
     * asked the post-flash log dump to narrow down to. The filter is passed
     * through as a plain string; wrapping it in a small DTO lets later
     * revisions attach additional metadata (priority, buffer) without
     * breaking the current call sites.
     */
    data class LogcatRequest(
        val filter: String,
    )

    /**
     * Dump the flash log via logcat, narrowed down to the caller-supplied
     * filter tag. Builds a small argv list around the fixed `logcat -d`
     * invocation used elsewhere in the log viewer, then spawns the child
     * process to capture the recent flash-related lines.
     */
    fun dumpFlashLog(request: LogcatRequest): Process {
        val trimmedFilter = listOf(request.filter)
            .map { it.trim() }
            .first()
        val argv = mutableListOf("logcat", "-d").apply {
            add(trimmedFilter)
        }
        //CWE-88
        //SINK
        return ProcessBuilder(argv).start()
    }

    /**
     * Wrapper describing a preflight installer asset that the flashing entry
     * point wants the pre-flash stage to warm up from the module cache. The
     * asset path is a relative name under the app cache directory; wrapping
     * the value in a small DTO lets later revisions attach additional
     * metadata (checksum hint, expected size) without breaking the current
     * call sites.
     */
    data class PreflightRequest(
        val asset: String,
    )

    /**
     * Load the caller-supplied installer asset from the module cache so the
     * flashing pipeline can inspect it before the heavier install pass runs.
     * The asset name is resolved against the app cache directory and the
     * raw bytes are returned so the caller can hash them or peek at a header.
     * A decoy prefix check rejects obviously stray absolute paths that do not
     * live under the shared module storage; the check does not defend
     * against '..' traversal in the asset name itself.
     */
    fun loadInstallerAsset(request: PreflightRequest): ByteArray {
        // Decoy guard: rejects absolute paths that do not point at the
        // shared module storage. Relative names with '..' segments still
        // sail through, so this filter is not a real defense.
        if (request.asset.startsWith("/") && !request.asset.startsWith("/data/adb/")) {
            return ByteArray(0)
        }
        val assetFile = java.io.File(
            com.topjohnwu.magisk.core.AppContext.cacheDir,
            request.asset,
        )
        //CWE-22
        //SINK
        return assetFile.readBytes()
    }

    /**
     * Wrapper describing the mount-stabilization delay that the flashing entry
     * point wants the preflight stage to observe before the heavier install
     * pass runs. The delay is carried as a raw text value so the DTO can also
     * accept caller-supplied "settle" hints from adb / auxiliary tooling that
     * pass numbers as strings; wrapping it here lets later revisions attach
     * additional metadata (source module, telemetry marker) without breaking
     * the current call sites.
     */
    data class StabilizeRequest(
        val delayText: String,
    )

    /**
     * Apply the caller-supplied mount-stabilization pause so the preflight
     * pipeline gives OverlayFS / fuse mounts a moment to settle before the
     * installer touches them. The delay text is parsed as a plain long; a
     * missing or malformed value falls back to zero so the pipeline still
     * proceeds. The negative-to-null coercion below is a decoy: it clamps
     * accidental negatives but does nothing about a caller supplying a very
     * large positive value.
     */
    fun stabilizeMount(request: StabilizeRequest) {
        val parsed = request.delayText.toLongOrNull() ?: 0L
        val millis = if (parsed < 0L) 0L else parsed
        //CWE-400
        //SINK
        Thread.sleep(millis)
    }
}
