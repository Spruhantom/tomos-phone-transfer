package org.tomos.transfer.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Before
import org.junit.Test
import org.robolectric.RuntimeEnvironment
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.junit.runner.RunWith

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class PendingTransferStoreTest {
    private lateinit var store: PendingTransferStore

    @Before
    fun setUp() {
        val context = RuntimeEnvironment.getApplication()
        context.getSharedPreferences("pending_transfer_attempt", android.content.Context.MODE_PRIVATE)
            .edit().clear().commit()
        store = PendingTransferStore(context)
    }

    @Test
    fun retryForSamePeerAndSourceReusesTransferId() {
        val first = store.getOrCreate("peer-a", "content://provider/file/1")
        val retry = store.getOrCreate("peer-a", "content://provider/file/1")

        assertEquals(first, retry)
    }

    @Test
    fun freshReceiverInvitationCanReuseIdForSamePeerAndSource() {
        val first = store.getOrCreate("peer-a", "content://provider/file/1")
        // A new QR token is intentionally not part of the key; device identity is stable.
        val afterReceiverRestart = store.getOrCreate("peer-a", "content://provider/file/1")

        assertEquals(first, afterReceiverRestart)
    }

    @Test
    fun differentPeerOrSourceStartsANewAttempt() {
        val first = store.getOrCreate("peer-a", "content://provider/file/1")

        assertNotEquals(first, store.getOrCreate("peer-b", "content://provider/file/1"))
        assertNotEquals(first, store.getOrCreate("peer-a", "content://provider/file/2"))
    }

    @Test
    fun completedAttemptIsCleared() {
        val first = store.getOrCreate("peer-a", "content://provider/file/1")
        store.complete("peer-a", "content://provider/file/1")

        assertNotEquals(first, store.getOrCreate("peer-a", "content://provider/file/1"))
    }

    @Test
    fun completionForDifferentAttemptDoesNotClearCurrentAttempt() {
        val current = store.getOrCreate("peer-a", "content://provider/file/1")
        store.complete("peer-b", "content://provider/file/1")

        assertEquals(current, store.getOrCreate("peer-a", "content://provider/file/1"))
    }
}
