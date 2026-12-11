package org.tomos.transfer.service

import android.content.Context
import android.os.PowerManager
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowPowerManager

@RunWith(RobolectricTestRunner::class)
class TransferWakeLockTest {
    private lateinit var wakeLock: TransferWakeLock
    private lateinit var powerManager: PowerManager

    @Before
    fun setUp() {
        val context: Context = RuntimeEnvironment.getApplication()
        powerManager = context.getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = TransferWakeLock(context)
    }

    @After
    fun tearDown() {
        if (::wakeLock.isInitialized) wakeLock.release()
    }

    @Test
    fun acquireHoldsAPartialWakeLock() {
        wakeLock.acquire()
        assertTrue(wakeLock.isHeld)
        val current = ShadowPowerManager.getLatestWakeLock()
        assertNotNull(current)
        assertTrue(current.isHeld)
    }

    @Test
    fun releaseDropsTheWakeLock() {
        wakeLock.acquire()
        wakeLock.release()
        assertFalse(wakeLock.isHeld)
        assertFalse(ShadowPowerManager.getLatestWakeLock().isHeld)
    }

    @Test
    fun repeatedAcquireKeepsOneWakeLock() {
        wakeLock.acquire()
        wakeLock.acquire()
        wakeLock.release()
        assertFalse(wakeLock.isHeld)
    }

    @Test
    fun releaseWithoutAcquireIsSafe() {
        wakeLock.release()
        assertFalse(wakeLock.isHeld)
    }
}
