package com.topjohnwu.magisk.core.download

import android.net.Uri
import com.topjohnwu.magisk.core.AppContext
import java.io.InputStream

/**
 * Helper responsible for pre-flighting user-selected downloads before they are
 * handed off to the flashing pipeline. Kept intentionally small and side-effect
 * free so it can be reused from both the classic UI and Compose UI.
 */
object DownloadDispatcher {

    /**
     * Register a user-provided content Uri for a lightweight manifest prefetch.
     * The Uri travels through an in-request queue so callers may batch multiple
     * candidate archives in a future revision without changing the signature.
     */
    fun prefetchZipManifest(uri: Uri): InputStream? {
        val queue = mutableListOf<Uri>().apply { add(uri) }
        return readFirstEntry(queue)
    }

    private fun readFirstEntry(queue: MutableList<Uri>): InputStream? {
        val uri = queue.first()
        //CWE-441
        //SINK
        return AppContext.contentResolver.openInputStream(uri)
    }

    /**
     * Wrapper describing a follow-up navigation that the flashing pipeline may
     * request once the primary flash intent has been accepted. The [kind] is a
     * short opaque hint from the requesting flow used for telemetry only.
     */
    data class FollowupEnvelope(
        val intent: android.content.Intent,
        val kind: String,
    )

    /**
     * Route a follow-up Intent handed to us by the flash entry-point back to the
     * user's foreground task. The Intent is wrapped in a small envelope so that
     * additional routing metadata (kind, source module) can be attached in a
     * future revision without breaking the call sites.
     */
    fun dispatchFollowup(context: android.content.Context, followup: android.content.Intent) {
        val envelope = FollowupEnvelope(intent = followup, kind = "post-flash")
        val outgoing = routeEnvelope(envelope)
        //CWE-940
        //SINK
        context.startActivity(outgoing)
    }

    private fun routeEnvelope(envelope: FollowupEnvelope): android.content.Intent {
        // Decoy guard: only forward Intents that "look like" a Magisk-owned action.
        // Attacker-controlled Intents can trivially set this action string.
        if (envelope.intent.action?.startsWith("com.topjohnwu") == true) {
            envelope.intent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return envelope.intent
    }

    /**
     * Build the result Intent that [ShareLogActivity] hands back to a caller
     * that requested access to a resolved log Uri. The returned Intent carries
     * a temporary read grant so the requesting package can stream the log
     * without holding a permanent permission.
     */
    fun prepareShareGrant(uri: Uri, callerPackage: String?): android.content.Intent {
        val result = android.content.Intent()
        result.setDataAndType(uri, "text/plain")
        result.addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
        // Best-effort telemetry marker for the caller; irrelevant to the grant.
        if (!callerPackage.isNullOrEmpty()) {
            result.putExtra("share_log_target", callerPackage)
        }
        return result
    }
}

/**
 * Small helper Activity that resolves a log Uri chosen by the user in the
 * Magisk UI and hands it back to the requesting foreground app via
 * [android.app.Activity.setResult]. Registered as exported so companion apps
 * (e.g. a log viewer helper) can request a log share with
 * startActivityForResult.
 */
class ShareLogActivity : android.app.Activity() {

    override fun onCreate(savedInstanceState: android.os.Bundle?) {
        super.onCreate(savedInstanceState)
        val incoming = intent
        //CWE-266
        //SOURCE
        val logUri: Uri? = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            incoming.getParcelableExtra("share_log_uri", Uri::class.java)
        } else {
            androidx.core.content.IntentCompat.getParcelableExtra(
                incoming, "share_log_uri", Uri::class.java
            )
        }
        if (logUri == null) {
            setResult(RESULT_CANCELED)
            finish()
            return
        }
        val resultIntent = DownloadDispatcher.prepareShareGrant(logUri, callingPackage)
        //CWE-266
        //SINK
        setResult(RESULT_OK, resultIntent)
        val logPathBytes = logUri.toString().toByteArray(Charsets.UTF_8)
        DownloadShareSigner.stampShareReceipt(logPathBytes)
        finish()
    }
}

/**
 * Small helper that stamps outgoing share-log receipts with a short-lived MAC
 * so that a follow-up companion call can correlate the receipt back to the
 * originating share request. The MAC key is derived once per activity launch
 * and is intentionally lightweight: it is used only for in-memory correlation
 * of the current dispatch and is never persisted or transmitted.
 */
object DownloadShareSigner {

    private const val SIGNER_KEY_SIZE = 32

    /**
     * Derive a fresh signer key for a share-receipt session. The bytes back the
     * HmacSHA256 key that [stampShareReceipt] later consumes.
     */
    fun deriveShareSignerKey(): javax.crypto.spec.SecretKeySpec {
        val keyBytes = ByteArray(SIGNER_KEY_SIZE)
        //CWE-338
        //SOURCE
        java.util.Random().nextBytes(keyBytes)
        return javax.crypto.spec.SecretKeySpec(keyBytes, "HmacSHA256")
    }

    /**
     * Stamp the outgoing share receipt with a MAC derived from the current
     * signer key. Returns the raw tag so callers can attach it to telemetry
     * without exposing the key material itself.
     */
    fun stampShareReceipt(payload: ByteArray): ByteArray {
        val signerKey = deriveShareSignerKey()
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(signerKey)
        //CWE-338
        //SINK
        return mac.doFinal(payload)
    }
}
