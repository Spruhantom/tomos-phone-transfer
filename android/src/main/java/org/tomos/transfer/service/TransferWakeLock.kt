package org.tomos.transfer.service

import android.content.Context
import android.os.PowerManager

/**
 * Keeps the CPU awake while a transfer is active.
 *
 * A foreground service keeps the process alive but does not stop the device from
 * entering a low-power state. A partial wake lock keeps the CPU running with the
 * screen off. The service holds it only while a send or receive runs.
 */
class TransferWakeLock(context: Context) {
    private val powerManager =
        context.applicationContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
    private var held: PowerManager.WakeLock? = null

    val isHeld: Boolean
        get() = held?.isHeld == true

    @Synchronized
    fun acquire() {
        if (isHeld) return
        val manager = powerManager ?: return
        held = manager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WAKE_LOCK_TAG).apply {
            setReferenceCounted(false)
            acquire()
        }
    }

    @Synchronized
    fun release() {
        val current = held ?: return
        held = null
        runCatching { if (current.isHeld) current.release() }
    }

    private companion object {
        const val WAKE_LOCK_TAG = "TomOS Transfer: active transfer"
    }
}
