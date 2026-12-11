package org.tomos.transfer.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.IBinder
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.tomos.transfer.MainActivity
import org.tomos.transfer.R
import org.tomos.transfer.discovery.AndroidDiscovery
import org.tomos.transfer.engine.AndroidTransferEngine
import org.tomos.transfer.engine.ApprovalHandler
import org.tomos.transfer.engine.BatchReceiveResult
import org.tomos.transfer.engine.BatchSendResult
import org.tomos.transfer.engine.FileStarted
import org.tomos.transfer.engine.PendingTransferStore
import org.tomos.transfer.engine.PreparedReceiver
import org.tomos.transfer.engine.TransferProgress
import org.tomos.transfer.pairing.PairingQrParser
import org.tomos.transfer.security.AndroidIdentityStore
import org.tomos.transfer.security.AndroidTlsIdentityStore
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.Collections
import java.util.UUID

/**
 * Runs send and receive work in the foreground so a batch keeps going when the
 * activity is destroyed, the screen is locked, or the user switches apps.
 *
 * The service owns the native engine and the receiver socket. The activity only
 * renders [TransferSession.state] and answers approval prompts.
 */
class TransferService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var engine: AndroidTransferEngine
    private lateinit var pendingTransferStore: PendingTransferStore
    private var receiver: PreparedReceiver? = null
    private lateinit var wakeLock: TransferWakeLock
    private var discovery: AndroidDiscovery? = null
    private var lastNotificationUpdate = 0L
    private var activeFileIndex = 0
    private var activeFileTotal = 0

    override fun onCreate() {
        super.onCreate()
        createChannel()
        pendingTransferStore = PendingTransferStore(applicationContext)
        wakeLock = TransferWakeLock(applicationContext)
        engine = AndroidTransferEngine(
            contentResolver = contentResolver,
            identityStore = AndroidIdentityStore(applicationContext),
            tlsIdentityStore = AndroidTlsIdentityStore(applicationContext),
            filesDir = filesDir,
            approval = approvalHandler,
            onProgress = ::publishProgress,
            onFileStarted = ::publishFileStarted
        )
        discovery = AndroidDiscovery(
            context = applicationContext,
            onDevice = { },
            onDeviceLost = { }
        )
        scope.launch {
            runCatching { engine.restoreIdentity() }
                .onSuccess {
                    TransferSession.update { state -> state.copy(identityStatus = "Secure device identity ready") }
                }
                .onFailure { error ->
                    TransferSession.update { state ->
                        state.copy(identityStatus = "Secure identity unavailable: ${error.message ?: "unknown error"}")
                    }
                }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForeground(NOTIFICATION_ID, buildNotification("Preparing transfer…"))
        when (intent?.action) {
            ACTION_START_RECEIVER -> startReceiver()
            ACTION_STOP_RECEIVER -> stopReceiver()
            ACTION_SEND -> beginSend(intent)
            else -> if (receiver == null) finishIfIdle()
        }
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        wakeLock.release()
        runCatching { receiver?.close() }
        receiver = null
        discovery?.close()
        discovery = null
        scope.cancel()
        runCatching { engine.close() }
        super.onDestroy()
    }

    private fun startReceiver() {
        if (receiver != null) return
        TransferSession.update { state ->
            state.copy(
                receiverStatus = "Preparing secure receiver…",
                transferStatus = "Waiting for an authenticated sender…",
                receivedFiles = emptyList(),
                progress = null,
                activeFile = null,
                pairingPayload = null,
                receiverPort = null
            )
        }
        wakeLock.acquire()
        scope.launch {
            runCatching {
                val host = findAdvertisedIpv4Address()
                engine.createReceiver(host)
            }.onSuccess { prepared ->
                receiver = prepared
                TransferSession.update { state ->
                    state.copy(
                        receiverStatus = "Waiting for an authenticated sender on port ${prepared.port}",
                        pairingPayload = prepared.pairingPayload,
                        receiverPort = prepared.port.toInt(),
                        isReceiving = true
                    )
                }
                updateNotification("Waiting for a sender on port ${prepared.port}")
                runCatching {
                    discovery?.startAdvertising(
                        prepared.port.toInt(),
                        PairingQrParser.parse(prepared.pairingPayload).deviceId
                    )
                }
                runCatching { engine.receiveBatch(prepared) }
                    .onSuccess { result -> publishReceived(result) }
                    .onFailure { error ->
                        TransferSession.update { state ->
                            state.copy(transferStatus = "Receive failed: ${error.message ?: "unknown error"}")
                        }
                    }
                closeReceiver()
            }.onFailure { error ->
                TransferSession.update { state ->
                    state.copy(
                        receiverStatus = "Could not start receiver: ${error.message ?: "unknown error"}",
                        isReceiving = false
                    )
                }
                finishIfIdle()
            }
        }
    }

    private fun stopReceiver() {
        val prepared = receiver
        receiver = null
        runCatching { discovery?.stopAdvertising() }
        TransferSession.update { state ->
            state.copy(
                receiverStatus = "Receiver stopped",
                pairingPayload = null,
                receiverPort = null,
                isReceiving = false,
                progress = null,
                activeFile = null
            )
        }
        if (prepared != null) {
            scope.launch { runCatching { prepared.close() } }
        }
        finishIfIdle()
    }

    private fun closeReceiver() {
        receiver = null
        runCatching { discovery?.stopAdvertising() }
        TransferSession.update { state ->
            state.copy(isReceiving = false, pairingPayload = null, receiverPort = null)
        }
        finishIfIdle()
    }

    private fun beginSend(intent: Intent) {
        val invitation = intent.getStringExtra(EXTRA_INVITATION) ?: return
        val peerDeviceId = intent.getStringExtra(EXTRA_PEER_ID) ?: return
        val uriValues = intent.getStringArrayListExtra(EXTRA_URIS) ?: return
        val idValues = intent.getStringArrayListExtra(EXTRA_TRANSFER_IDS) ?: return
        if (uriValues.isEmpty() || uriValues.size != idValues.size) return
        val uris = uriValues.map(Uri::parse)
        val transferIds = runCatching { idValues.map(UUID::fromString) }.getOrNull() ?: return

        TransferSession.update { state ->
            state.copy(
                isSending = true,
                progress = null,
                activeFile = null,
                transferStatus = "Preparing ${uris.size} file(s) and connecting securely…"
            )
        }
        wakeLock.acquire()
        updateNotification("Sending ${uris.size} file(s)…")
        scope.launch {
            runCatching { engine.sendFiles(invitation, uris, transferIds) }
                .onSuccess { result ->
                    uris.forEachIndexed { index, uri ->
                        val id = transferIds[index].toString()
                        if (result.sent.any { it.transferId == id }) {
                            pendingTransferStore.complete(peerDeviceId, uri.toString())
                        }
                    }
                    TransferSession.update { state ->
                        state.copy(transferStatus = describeBatch("Sent", result))
                    }
                }
                .onFailure { error ->
                    TransferSession.update { state ->
                        state.copy(
                            transferStatus = "Send failed: ${error.message ?: "unknown error"}. " +
                                "Retry will reuse the same transfer IDs."
                        )
                    }
                }
            TransferSession.update { state -> state.copy(isSending = false, progress = null, activeFile = null) }
            finishIfIdle()
        }
    }

    private fun publishProgress(progress: TransferProgress) {
        TransferSession.update { state -> state.copy(progress = progress) }
        val now = System.currentTimeMillis()
        if (now - lastNotificationUpdate > 1000L) {
            lastNotificationUpdate = now
            val percent = (progress.fraction * 100).toInt().coerceIn(0, 100)
            updateNotification("Transferring… $percent%")
        }
    }

    private fun publishFileStarted(started: FileStarted) {
        activeFileIndex = started.index
        activeFileTotal = started.total
        TransferSession.update { state ->
            state.copy(activeFile = "File ${started.index} of ${started.total}: ${started.fileName}")
        }
    }

    private fun publishReceived(result: BatchReceiveResult) {
        val items = result.files.mapNotNull { file ->
            file.path?.let { path ->
                ReceivedItem(path, file.fileName ?: path.substringAfterLast('/'))
            }
        }
        TransferSession.update { state ->
            state.copy(
                receivedFiles = items,
                transferStatus = describeBatch("Received", result),
                receiverStatus = "Transfer completed"
            )
        }
    }

    private val approvalHandler = object : ApprovalHandler {
        override fun approvePeer(deviceId: String, publicKey: ByteArray): Boolean =
            TransferSession.approvals.request(
                "Trust incoming device?",
                "Device ID: $deviceId\n\nOnly approve if you expected this transfer and can verify the peer."
            )

        override fun approveFile(fileName: String, sizeBytes: Long, sha256: String): Boolean {
            val position = if (activeFileTotal > 1) " (file $activeFileIndex of $activeFileTotal)" else ""
            return TransferSession.approvals.request(
                "Accept incoming file$position?",
                "File: $fileName\nSize: $sizeBytes bytes\nSHA-256: $sha256"
            )
        }
    }

    private fun describeBatch(prefix: String, result: BatchSendResult): String {
        val lines = mutableListOf("$prefix ${result.sent.size} file(s), ${result.sent.sumOf { it.bytesSent }} bytes")
        result.rejected.forEach { rejected ->
            lines.add("Declined by peer: ${rejected.fileName} (${rejected.reason})")
        }
        return lines.joinToString("\n")
    }

    private fun describeBatch(prefix: String, result: BatchReceiveResult): String {
        val lines = mutableListOf(
            "$prefix ${result.files.size} file(s), ${result.files.sumOf { it.bytesTransferred }} bytes" +
                (result.peerDeviceId?.let { " from device $it" } ?: "")
        )
        result.files.forEach { file -> file.path?.let { lines.add("Saved: ${file.fileName ?: it}") } }
        result.rejected.forEach { rejected ->
            lines.add("Declined: ${rejected.fileName} (${rejected.reason})")
        }
        return lines.joinToString("\n")
    }

    private fun finishIfIdle() {
        if (receiver != null || TransferSession.state.value.isSending) return
        wakeLock.release()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun updateNotification(text: String) {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun buildNotification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("TomOS Transfer")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(open)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun createChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "Transfers", NotificationManager.IMPORTANCE_LOW).apply {
                description = "Shows progress for active device transfers"
                setShowBadge(false)
            }
        )
    }

    private fun findAdvertisedIpv4Address(): String {
        val interfaces = Collections.list(NetworkInterface.getNetworkInterfaces())
        val address = interfaces.asSequence()
            .filter { it.isUp && !it.isLoopback }
            .flatMap { Collections.list(it.inetAddresses).asSequence() }
            .filterIsInstance<Inet4Address>()
            .firstOrNull { !it.isLoopbackAddress && !it.isLinkLocalAddress }
        return address?.hostAddress
            ?: throw IllegalStateException("No active Wi-Fi or LAN IPv4 address was found")
    }

    companion object {
        private const val CHANNEL_ID = "transfer_service"
        private const val NOTIFICATION_ID = 1001
        private const val ACTION_START_RECEIVER = "org.tomos.transfer.action.START_RECEIVER"
        private const val ACTION_STOP_RECEIVER = "org.tomos.transfer.action.STOP_RECEIVER"
        private const val ACTION_SEND = "org.tomos.transfer.action.SEND"
        private const val EXTRA_INVITATION = "invitation"
        private const val EXTRA_PEER_ID = "peer_id"
        private const val EXTRA_URIS = "uris"
        private const val EXTRA_TRANSFER_IDS = "transfer_ids"

        fun startReceiver(context: Context) {
            start(context, Intent(context, TransferService::class.java).setAction(ACTION_START_RECEIVER))
        }

        fun stopReceiver(context: Context) {
            start(context, Intent(context, TransferService::class.java).setAction(ACTION_STOP_RECEIVER))
        }

        fun send(
            context: Context,
            invitationPayload: String,
            peerDeviceId: String,
            sources: List<Uri>,
            transferIds: List<UUID>
        ) {
            val intent = Intent(context, TransferService::class.java)
                .setAction(ACTION_SEND)
                .putExtra(EXTRA_INVITATION, invitationPayload)
                .putExtra(EXTRA_PEER_ID, peerDeviceId)
                .putStringArrayListExtra(EXTRA_URIS, ArrayList(sources.map(Uri::toString)))
                .putStringArrayListExtra(EXTRA_TRANSFER_IDS, ArrayList(transferIds.map(UUID::toString)))
            start(context, intent)
        }

        private fun start(context: Context, intent: Intent) {
            context.startForegroundService(intent)
        }
    }
}
