package org.tomos.transfer.service

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.tomos.transfer.engine.TransferProgress

/**
 * One received file that is ready to open or share.
 */
data class ReceivedItem(val path: String, val name: String)

/**
 * A pending approval question from the native engine.
 */
data class ApprovalPrompt(val id: Long, val title: String, val message: String)

/**
 * State of the transfer service that the activity renders.
 */
data class TransferState(
    val identityStatus: String = "Preparing secure device identity…",
    val receiverStatus: String = "Not receiving",
    val transferStatus: String = "No transfer started",
    val pairingPayload: String? = null,
    val receiverPort: Int? = null,
    val progress: TransferProgress? = null,
    val activeFile: String? = null,
    val receivedFiles: List<ReceivedItem> = emptyList(),
    val isSending: Boolean = false,
    val isReceiving: Boolean = false
)

/**
 * Process-wide transfer state. The foreground service owns the native engine and
 * writes here; the activity only reads and shows approval prompts.
 */
object TransferSession {
    private val mutableState = MutableStateFlow(TransferState())
    val state: StateFlow<TransferState> = mutableState.asStateFlow()
    val approvals = ApprovalBridge()

    fun update(block: (TransferState) -> TransferState) {
        mutableState.update(block)
    }
}

/**
 * Bridges synchronous native approval callbacks to a Compose dialog.
 *
 * The native call blocks on a worker thread. The activity shows the prompt and
 * answers it. If no answer arrives in time, the request is declined.
 */
class ApprovalBridge(
    private val timeoutMillis: Long = 120_000L
) {
    private val mutablePrompt = MutableStateFlow<ApprovalPrompt?>(null)
    val prompt: StateFlow<ApprovalPrompt?> = mutablePrompt.asStateFlow()

    private val lock = Any()
    private var sequence = 0L
    private var pending: CompletableDeferred<Boolean>? = null

    fun request(title: String, message: String): Boolean {
        val deferred = CompletableDeferred<Boolean>()
        val question = synchronized(lock) {
            sequence += 1
            // Replace a stale question: one prompt at a time.
            pending?.complete(false)
            pending = deferred
            ApprovalPrompt(sequence, title, message)
        }
        mutablePrompt.value = question
        return try {
            runBlocking { withTimeoutOrNull(timeoutMillis) { deferred.await() } } ?: false
        } finally {
            synchronized(lock) {
                if (pending === deferred) pending = null
            }
            mutablePrompt.update { current -> current?.takeIf { it.id != question.id } }
        }
    }

    fun answer(id: Long, approved: Boolean) {
        val deferred = synchronized(lock) {
            if (mutablePrompt.value?.id != id) return
            pending.also { pending = null }
        }
        mutablePrompt.update { current -> current?.takeIf { it.id != id } }
        deferred?.complete(approved)
    }
}
