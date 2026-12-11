package org.tomos.transfer.engine

import android.content.Context
import java.security.MessageDigest
import java.util.UUID

/**
 * Keeps one resumable outgoing transfer attempt across Activity/process restarts.
 *
 * The pairing token and QR payload are deliberately not persisted. The stable
 * peer identity and source URI identify the retry attempt, allowing the user
 * to scan a freshly issued QR invitation after the receiver restarts.
 */
class PendingTransferStore(context: Context) {
    private val preferences = context.applicationContext.getSharedPreferences(
        PREFERENCES_NAME,
        Context.MODE_PRIVATE
    )

    @Synchronized
    fun getOrCreate(peerDeviceId: String, sourceUri: String): UUID {
        require(peerDeviceId.isNotBlank()) { "Peer device identity is required" }
        require(sourceUri.isNotBlank()) { "Source URI is required" }
        val fingerprint = fingerprint(peerDeviceId, sourceUri)
        val existingFingerprint = preferences.getString(KEY_FINGERPRINT, null)
        val existingId = preferences.getString(KEY_TRANSFER_ID, null)
        if (existingFingerprint == fingerprint && existingId != null) {
            runCatching { UUID.fromString(existingId) }.getOrNull()?.let { return it }
        }

        val created = UUID.randomUUID()
        preferences.edit()
            .putString(KEY_FINGERPRINT, fingerprint)
            .putString(KEY_TRANSFER_ID, created.toString())
            .apply()
        return created
    }

    @Synchronized
    fun complete(peerDeviceId: String, sourceUri: String) {
        if (preferences.getString(KEY_FINGERPRINT, null) == fingerprint(peerDeviceId, sourceUri)) {
            preferences.edit().remove(KEY_FINGERPRINT).remove(KEY_TRANSFER_ID).apply()
        }
    }

    private fun fingerprint(peerDeviceId: String, sourceUri: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$peerDeviceId\n$sourceUri".toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { byte -> "%02x".format(byte.toInt() and 0xff) }
    }

    private companion object {
        const val PREFERENCES_NAME = "pending_transfer_attempt"
        const val KEY_FINGERPRINT = "attempt_fingerprint"
        const val KEY_TRANSFER_ID = "transfer_id"
    }
}
