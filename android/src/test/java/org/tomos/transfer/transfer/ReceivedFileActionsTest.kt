package org.tomos.transfer.transfer

import android.content.Intent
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

    @Before
    fun setUp() {
        File(context.filesDir, "received").mkdirs()
    }

    @Test
    fun contentUriUsesPrivateFileProviderAuthority() {
        val file = receivedFile("photo.jpg")

        val uri = ReceivedFileActions.contentUri(context, file.absolutePath)

        assertEquals("content", uri.scheme)
        assertEquals("${context.packageName}.files", uri.authority)
    }

    @Test
    fun openIntentIsAReadOnlyViewIntent() {
        val file = receivedFile("notes.txt")

        val intent = ReceivedFileActions.openIntent(context, file.absolutePath)

        assertEquals(Intent.ACTION_VIEW, intent.action)
        assertEquals("text/plain", intent.type)
        assertTrue(intent.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0)
        assertTrue(intent.flags and Intent.FLAG_GRANT_WRITE_URI_PERMISSION == 0)
    }

    @Test
    fun shareIntentStreamsTheContentUri() {
        val file = receivedFile("archive.zip")

        val intent = ReceivedFileActions.shareIntent(context, file.absolutePath)

        assertEquals(Intent.ACTION_SEND, intent.action)
        assertEquals("application/zip", intent.type)
        assertEquals(
            ReceivedFileActions.contentUri(context, file.absolutePath),
            intent.getParcelableExtra(Intent.EXTRA_STREAM)
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun missingFileIsRejected() {
        ReceivedFileActions.contentUri(context, File(context.filesDir, "received/gone.bin").absolutePath)
    }

    @Test
    fun unknownExtensionFallsBackToBinaryType() {
        assertEquals("application/octet-stream", ReceivedFileActions.mimeType("received-file"))
    }

    private fun receivedFile(name: String): File =
        File(File(context.filesDir, "received"), name).apply { writeText("test payload") }
}
