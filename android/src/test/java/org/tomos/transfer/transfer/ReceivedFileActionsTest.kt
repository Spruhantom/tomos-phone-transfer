package org.tomos.transfer.transfer

import android.content.Intent
import android.net.Uri
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ReceivedFileActionsTest {
    private val context = RuntimeEnvironment.getApplication()
    private val actions = ReceivedFileActions { file ->
        Uri.parse("content://${ReceivedFileActions.AUTHORITY}/received/${file.name}")
    }

    @Before
    fun setUp() {
        File(context.filesDir, "received").mkdirs()
    }

    @Test
    fun contentUriUsesTheReceivedFileProviderAuthority() {
        val file = receivedFile("photo.jpg")

        val uri = actions.contentUri(file.absolutePath)

        assertEquals("content", uri.scheme)
        assertEquals(ReceivedFileActions.AUTHORITY, uri.authority)
    }

    @Test
    fun openIntentIsAReadOnlyViewIntent() {
        val file = receivedFile("notes.txt")

        val intent = actions.openIntent(file.absolutePath)

        assertEquals(Intent.ACTION_VIEW, intent.action)
        // MIME resolution comes from platform data, so assert consistency here.
        assertEquals(ReceivedFileActions.mimeType(file.absolutePath), intent.type)
        assertTrue(!intent.type.isNullOrBlank())
        assertTrue(intent.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0)
        assertTrue(intent.flags and Intent.FLAG_GRANT_WRITE_URI_PERMISSION == 0)
    }

    @Test
    fun shareIntentStreamsTheContentUri() {
        val file = receivedFile("archive.zip")

        val intent = actions.shareIntent(file.absolutePath)

        assertEquals(Intent.ACTION_SEND, intent.action)
        assertEquals(ReceivedFileActions.mimeType(file.absolutePath), intent.type)
        assertEquals(
            actions.contentUri(file.absolutePath),
            intent.getParcelableExtra(Intent.EXTRA_STREAM)
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun missingFileIsRejected() {
        actions.contentUri(File(context.filesDir, "received/gone.bin").absolutePath)
    }

    @Test
    fun unknownExtensionFallsBackToBinaryType() {
        assertEquals("application/octet-stream", ReceivedFileActions.mimeType("received-file"))
    }

    private fun receivedFile(name: String): File =
        File(File(context.filesDir, "received"), name).apply { writeText("test payload") }
}
