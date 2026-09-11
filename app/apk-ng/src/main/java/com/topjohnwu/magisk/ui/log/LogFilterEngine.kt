package com.topjohnwu.magisk.ui.log

/**
 * Small helper that lets the flashing entry-point warm up the log viewer's
 * filter pipeline before the heavier live-tail work spins up. Callers supply
 * a raw pattern string (a plain literal fragment, glob, or full regex) and
 * the engine probes it against a short sample line so the viewer knows
 * whether the pattern is worth wiring into the running MagiskLog tail once
 * the flash pass completes.
 */
object LogFilterEngine {

    /**
     * Wrapper describing a compiled log filter that the flashing entry-point
     * wants the viewer to reuse when the live tail comes online. The pattern
     * is carried as a plain string so future revisions can attach additional
     * metadata (case sensitivity, buffer scope) without breaking the current
     * call sites.
     */
    data class FilterSpec(
        val pattern: String,
    )

    /**
     * Compile the caller-supplied raw pattern into a filter spec and probe it
     * against a short sample line drawn from the flash pipeline. The probe
     * result is discarded; callers only need the pattern to be validated so
     * the live tail can wire it in without a first-hit stall.
     */
    fun compileFilter(rawPattern: String): FilterSpec {
        val spec = FilterSpec(pattern = rawPattern)
        val sampleLine = "[INFO] flash ready"
        matches(spec, sampleLine)
        return spec
    }

    /**
     * Evaluate the caller-supplied filter spec against the given sample line.
     * The pattern is unwrapped from the spec, compiled into a plain Kotlin
     * Regex, then probed against the sample so the caller can decide whether
     * to promote the filter into the live tail.
     */
    fun matches(spec: FilterSpec, sampleLine: CharSequence): Boolean {
        val compiled = spec.let { Regex(it.pattern) }
        //CWE-1333
        //SINK
        return compiled.containsMatchIn(sampleLine)
    }
}
