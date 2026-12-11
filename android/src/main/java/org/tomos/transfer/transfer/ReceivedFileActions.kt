package org.tomos.transfer.transfer

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.webkit.MimeTypeMap
import androidx.core.content.FileProvider
import java.io.File

/**
 * Builds read-only intents for a file this app received and verified.
 *
 * The received directory is exposed through a non-exported FileProvider so the
 * receiving app needs no broad storage permission and no other app can browse
 * the folder. Temporary resume state and outgoing staging are never exposed.
 *
 * URI creation is injectable so the intent rules can be unit tested without an
 * Android content provider; [forContext] supplies the real FileProvider.
 */
class ReceivedFileActions(private val uriForFile: (File) -> Uri) {

    fun openIntent(filePath: String): Intent {
        val uri = contentUri(filePath)
        return Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, mimeType(filePath))
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    fun shareIntent(filePath: String): Intent {
        val uri = contentUri(filePath)
        return Intent(Intent.ACTION_SEND).apply {
            type = mimeType(filePath)
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    fun contentUri(filePath: String): Uri {
        val file = File(filePath)
        require(file.isFile) { "Received file is no longer available" }
        return uriForFile(file)
    }

    companion object {
        /** Must match the FileProvider authority declared in AndroidManifest.xml. */
        const val AUTHORITY = "org.tomos.transfer.files"

        fun forContext(context: Context) = ReceivedFileActions { file ->
            FileProvider.getUriForFile(context, AUTHORITY, file)
        }

        fun mimeType(filePath: String): String {
            val extension = filePath.substringAfterLast('.', "").lowercase()
            return MimeTypeMap.getSingleton().getMimeTypeFromExtension(extension)
                ?: "application/octet-stream"
        }
    }
}
