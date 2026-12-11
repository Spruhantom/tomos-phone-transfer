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
 * receiving app does not need broad storage permissions and no other app can
 * browse the folder. Temporary resume state and outgoing staging directories are
 * never exposed.
 */
object ReceivedFileActions {
    private const val AUTHORITY_SUFFIX = ".files"

    fun contentUri(context: Context, filePath: String): Uri {
        val file = File(filePath)
        require(file.isFile) { "Received file is no longer available" }
        return FileProvider.getUriForFile(
            context,
            context.packageName + AUTHORITY_SUFFIX,
            file
        )
    }

    fun openIntent(context: Context, filePath: String): Intent {
        val uri = contentUri(context, filePath)
        return Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, mimeType(filePath))
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    fun shareIntent(context: Context, filePath: String): Intent {
        val uri = contentUri(context, filePath)
        return Intent(Intent.ACTION_SEND).apply {
            type = mimeType(filePath)
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    fun mimeType(filePath: String): String {
        val extension = filePath.substringAfterLast('.', "").lowercase()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(extension)
            ?: "application/octet-stream"
    }
}
