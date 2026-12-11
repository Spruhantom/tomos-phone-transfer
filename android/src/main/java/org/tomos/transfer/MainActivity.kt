package org.tomos.transfer

import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.DialogInterface
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.journeyapps.barcodescanner.BarcodeEncoder
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.tomos.transfer.discovery.AndroidDiscovery
import org.tomos.transfer.discovery.NearbyTransferDevice
import org.tomos.transfer.engine.AndroidTransferEngine
import org.tomos.transfer.engine.ApprovalHandler
import org.tomos.transfer.engine.BatchReceiveResult
import org.tomos.transfer.engine.PreparedReceiver
import org.tomos.transfer.engine.PendingTransferStore
import org.tomos.transfer.engine.TransferProgress
import org.tomos.transfer.engine.TransferResult
import org.tomos.transfer.pairing.PairingQrParser
import org.tomos.transfer.pairing.NearbyInvitationMatcher
import org.tomos.transfer.security.AndroidIdentityStore
import org.tomos.transfer.security.AndroidTlsIdentityStore
import org.tomos.transfer.transfer.ReceivedFileActions
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

private const val MAX_PICKED_FILES = 100

private data class PickedFile(val uri: Uri, val name: String)

private data class ReceivedFileItem(val path: String, val name: String)

class MainActivity : ComponentActivity() {
    private var identityStatus by mutableStateOf("Preparing secure device identity…")
    private var pairingStatus by mutableStateOf("Scan another device's QR code, or create a receiver QR code.")
    private var scannedDevice by mutableStateOf<String?>(null)
    private var scannedPayload by mutableStateOf<String?>(null)
    private val selectedFiles = mutableStateListOf<PickedFile>()
    private val receivedFiles = mutableStateListOf<ReceivedFileItem>()
    private var activeFileLabel by mutableStateOf<String?>(null)
    private var incomingIndex by mutableStateOf(0)
    private var incomingTotal by mutableStateOf(0)
    private var receiverQr by mutableStateOf<Bitmap?>(null)
    private var receiverStatus by mutableStateOf("Not receiving")
    private var transferStatus by mutableStateOf("No transfer started")
    private var transferProgress by mutableStateOf<TransferProgress?>(null)
    private var isSending by mutableStateOf(false)
    private lateinit var pendingTransferStore: PendingTransferStore
    private var activeReceiver: PreparedReceiver? = null
    private val nearbyDevices = mutableStateListOf<NearbyTransferDevice>()
    private var selectedNearbyDevice by mutableStateOf<NearbyTransferDevice?>(null)
    private val activityScope = MainScope()
    private val receivedFileActions by lazy { ReceivedFileActions.forContext(this) }
    private var discovery: AndroidDiscovery? = null
    private lateinit var transferEngine: AndroidTransferEngine

    private val qrScanner = registerForActivityResult(ScanContract()) { result ->
        val contents = result.contents ?: return@registerForActivityResult
        runCatching { PairingQrParser.parse(contents) }
            .onSuccess { invitation ->
                val selected = selectedNearbyDevice
                val mismatch = selected?.let { NearbyInvitationMatcher.mismatch(invitation, it) }
                if (mismatch != null) {
                    scannedDevice = null
                    scannedPayload = null
                    pairingStatus = "Nearby device verification failed: $mismatch"
                    return@onSuccess
                }
                scannedDevice = invitation.deviceId
                scannedPayload = invitation.encodedPayload
                selectedNearbyDevice = null
                pairingStatus = "Invitation validated for ${invitation.host}:${invitation.port}. The native engine will verify the pinned TLS certificate and device identity during connection."
            }
            .onFailure { error ->
                scannedDevice = null
                scannedPayload = null
                pairingStatus = "Pairing QR rejected: ${error.message ?: "invalid invitation"}"
            }
    }

    // The system photo picker needs no storage permission and returns photos and videos.
    private val photoPicker = registerForActivityResult(
        ActivityResultContracts.PickMultipleVisualMedia(MAX_PICKED_FILES)
    ) { uris -> addPickedFiles(uris) }

    private val documentPicker = registerForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris -> addPickedFiles(uris) }

    private fun addPickedFiles(uris: List<Uri>) {
        val added = uris.take(MAX_PICKED_FILES - selectedFiles.size).map { uri ->
            PickedFile(uri, displayName(uri))
        }
        selectedFiles.addAll(added)
        transferStatus = when {
            selectedFiles.isEmpty() -> "No transfer started"
            else -> "${selectedFiles.size} file(s) selected"
        }
    }

    private fun displayName(uri: Uri): String =
        contentResolver.query(
            uri,
            arrayOf(android.provider.OpenableColumns.DISPLAY_NAME),
            null,
            null,
            null
        )?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null }
            ?: uri.lastPathSegment
            ?: "transfer-file"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        pendingTransferStore = PendingTransferStore(applicationContext)

        transferEngine = AndroidTransferEngine(
            contentResolver = contentResolver,
            identityStore = AndroidIdentityStore(applicationContext),
            tlsIdentityStore = AndroidTlsIdentityStore(applicationContext),
            filesDir = filesDir,
            approval = object : ApprovalHandler {
                override fun approvePeer(deviceId: String, publicKey: ByteArray): Boolean =
                    requestApproval(
                        "Trust incoming device?",
                        "Device ID: $deviceId\n\nOnly approve if you expected this transfer and can verify the peer."
                    )

                override fun approveFile(fileName: String, sizeBytes: Long, sha256: String): Boolean {
                    val position = if (incomingTotal > 1) " (file $incomingIndex of $incomingTotal)" else ""
                    return requestApproval(
                        "Accept incoming file$position?",
                        "File: $fileName\nSize: ${sizeBytes.coerceAtLeast(0)} bytes\nSHA-256: $sha256"
                    )
                }
            },
            onProgress = { progress ->
                runOnUiThread { transferProgress = progress }
            },
            onFileStarted = { started ->
                runOnUiThread {
                    incomingIndex = started.index
                    incomingTotal = started.total
                    activeFileLabel = "File ${started.index} of ${started.total}: ${started.fileName}"
                }
            }
        )

        discovery = AndroidDiscovery(
            context = applicationContext,
            onDevice = { device ->
                runOnUiThread {
                    val existing = nearbyDevices.indexOfFirst { it.serviceName == device.serviceName }
                    if (existing >= 0) nearbyDevices[existing] = device else nearbyDevices.add(device)
                }
            },
            onDeviceLost = { serviceName ->
                runOnUiThread { nearbyDevices.removeAll { it.serviceName == serviceName } }
            }
        )

        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize().padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        item {
                            Text("TomOS Transfer", style = MaterialTheme.typography.headlineLarge)
                            Text("Private, direct device-to-device transfers", style = MaterialTheme.typography.bodyLarge)
                        }
                        item {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text("Device security", style = MaterialTheme.typography.titleMedium)
                                    Text(identityStatus)
                                    Text("Device identity and TLS keys are protected using Android Keystore-backed encrypted storage.",
                                        style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                        item {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Text("Receive a file", style = MaterialTheme.typography.titleMedium)
                                    Text(receiverStatus)
                                    receiverQr?.let { bitmap ->
                                        Image(
                                            bitmap = bitmap.asImageBitmap(),
                                            contentDescription = "TomOS Transfer pairing QR code",
                                            modifier = Modifier.size(240.dp)
                                        )
                                        Text("Scan this QR code on the sending device. Keep both devices on the same trusted network.")
                                    }
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Button(
                                            onClick = { startReceiver() },
                                            enabled = activeReceiver == null
                                        ) { Text("Create receive QR") }
                                        OutlinedButton(
                                            onClick = { stopReceiver() },
                                            enabled = activeReceiver != null
                                        ) { Text("Stop receiver") }
                                    }
                                }
                            }
                        }
                        item {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Text("Send photos, videos and files", style = MaterialTheme.typography.titleMedium)
                                    Text(pairingStatus, style = MaterialTheme.typography.bodyMedium)
                                    scannedDevice?.let { Text("Paired device ID: $it", style = MaterialTheme.typography.labelSmall) }
                                    Button(onClick = {
                                        val options = ScanOptions().apply {
                                            setPrompt(if (selectedNearbyDevice == null) "Scan a TomOS Transfer pairing QR code" else "Scan the QR code for ${selectedNearbyDevice?.serviceName}")
                                            setBeepEnabled(false)
                                            setOrientationLocked(false)
                                            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                                        }
                                        qrScanner.launch(options)
                                    }, modifier = Modifier.fillMaxWidth()) {
                                        Text(if (selectedNearbyDevice == null) "Scan receiver QR code" else "Verify selected device QR")
                                    }
                                    if (selectedFiles.isEmpty()) {
                                        Text("No files selected")
                                    } else {
                                        Text("${selectedFiles.size} file(s) selected")
                                        selectedFiles.take(5).forEach { picked ->
                                            Text(picked.name, style = MaterialTheme.typography.bodySmall)
                                        }
                                        if (selectedFiles.size > 5) {
                                            Text("…and ${selectedFiles.size - 5} more", style = MaterialTheme.typography.bodySmall)
                                        }
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            photoPicker.launch(
                                                PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo)
                                            )
                                        },
                                        enabled = selectedFiles.size < MAX_PICKED_FILES,
                                        modifier = Modifier.fillMaxWidth()
                                    ) { Text("Choose photos and videos") }
                                    OutlinedButton(
                                        onClick = { documentPicker.launch(arrayOf("*/*")) },
                                        enabled = selectedFiles.size < MAX_PICKED_FILES,
                                        modifier = Modifier.fillMaxWidth()
                                    ) { Text("Choose files") }
                                    if (selectedFiles.isNotEmpty()) {
                                        TextButton(
                                            onClick = {
                                                selectedFiles.clear()
                                                transferStatus = "No transfer started"
                                            },
                                            enabled = !isSending
                                        ) { Text("Clear selection") }
                                    }
                                    Button(
                                        onClick = { sendSelectedFiles() },
                                        enabled = scannedPayload != null && selectedFiles.isNotEmpty() && !isSending,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(
                                            when {
                                                isSending -> "Sending…"
                                                transferStatus.startsWith("Send failed:") -> "Retry transfer"
                                                selectedFiles.size > 1 -> "Send ${selectedFiles.size} files securely"
                                                else -> "Send securely"
                                            }
                                        )
                                    }
                                }
                            }
                        }
                        item {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text("Transfer status", style = MaterialTheme.typography.titleMedium)
                                    Text(transferStatus)
                                    activeFileLabel?.let { label ->
                                        Text(label, style = MaterialTheme.typography.bodySmall)
                                    }
                                    transferProgress?.let { progress ->
                                        LinearProgressIndicator(
                                            progress = { progress.fraction },
                                            modifier = Modifier.fillMaxWidth()
                                        )
                                        Text("${progress.bytesTransferred} / ${progress.totalBytes} bytes · ${progress.bytesPerSecond} B/s",
                                            style = MaterialTheme.typography.bodySmall)
                                    }
                                    receivedFiles.forEach { item ->
                                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Text(item.name, style = MaterialTheme.typography.bodyMedium)
                                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                                Button(onClick = { openReceivedFile(item.path) }) { Text("Open") }
                                                OutlinedButton(onClick = { shareReceivedFile(item.path) }) { Text("Share") }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        item {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Text("Nearby devices", style = MaterialTheme.typography.titleMedium)
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Button(onClick = {
                                            nearbyDevices.clear()
                                            discovery?.start()
                                        }) { Text("Find devices") }
                                        OutlinedButton(onClick = {
                                            discovery?.stop()
                                            nearbyDevices.clear()
                                        }) { Text("Stop discovery") }
                                    }
                                    if (nearbyDevices.isEmpty()) Text("No devices discovered yet.")
                                    nearbyDevices.forEach { device ->
                                        OutlinedButton(
                                            onClick = {
                                                selectedNearbyDevice = device
                                                scannedDevice = null
                                                scannedPayload = null
                                                pairingStatus = "Selected ${device.serviceName} at ${device.host}:${device.port}. Scan its QR code to verify the invitation before sending."
                                            },
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Text(
                                                if (selectedNearbyDevice?.serviceName == device.serviceName) {
                                                    "Selected: ${device.serviceName} — ${device.host}:${device.port}"
                                                } else {
                                                    "${device.serviceName} — ${device.host}:${device.port}"
                                                }
                                            )
                                        }
                                    }
                                    selectedNearbyDevice?.let { selected ->
                                        Text("QR verification is required for ${selected.serviceName}; discovery data alone cannot authorise a transfer.",
                                            style = MaterialTheme.typography.bodySmall)
                                    }
                                    Text("Discovery records are hints only. A QR invitation is required to establish trust.",
                                        style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                        item { Spacer(Modifier.height(8.dp)) }
                    }
                }
            }
        }

        activityScope.launch {
            runCatching { withContext(Dispatchers.IO) { transferEngine.restoreIdentity() } }
                .onSuccess { identityStatus = "Secure device identity ready" }
                .onFailure { error ->
                    identityStatus = "Secure identity unavailable: ${error.message ?: "unknown error"}"
                }
        }
    }

    private fun startReceiver() {
        if (activeReceiver != null) return
        receiverStatus = "Preparing secure receiver…"
        receivedFiles.clear()
        activeFileLabel = null
        transferProgress = null
        transferStatus = "Waiting for an authenticated sender…"
        activityScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    val host = findAdvertisedIpv4Address()
                    val receiver = transferEngine.createReceiver(host)
                    val bitmap = BarcodeEncoder().encodeBitmap(
                        receiver.pairingPayload,
                        BarcodeFormat.QR_CODE,
                        720,
                        720
                    )
                    receiver to bitmap
                }
            }.onSuccess { (receiver, bitmap) ->
                activeReceiver = receiver
                receiverQr = bitmap
                val advertised = runCatching {
                    discovery?.startAdvertising(receiver.port.toInt(), PairingQrParser.parse(receiver.pairingPayload).deviceId)
                    discovery?.start()
                }.isSuccess
                receiverStatus = if (advertised) {
                    "Waiting for an authenticated sender on port ${receiver.port}; nearby discovery is active"
                } else {
                    "Waiting for an authenticated sender on port ${receiver.port}; QR pairing remains available"
                }
                activityScope.launch {
                    runCatching {
                        withContext(Dispatchers.IO) { transferEngine.receiveBatch(receiver) }
                    }.onSuccess { result ->
                        receivedFiles.clear()
                        result.files.forEach { file ->
                            file.path?.let { path ->
                                receivedFiles.add(ReceivedFileItem(path, file.fileName ?: path.substringAfterLast('/')))
                            }
                        }
                        transferStatus = describeBatch("Received", result)
                        receiverStatus = "Transfer completed"
                    }.onFailure { error ->
                        transferStatus = "Receive failed: ${error.message ?: "unknown error"}"
                        receiverStatus = "Receiver stopped"
                    }
                    if (activeReceiver === receiver) {
                        activeReceiver = null
                        receiverQr = null
                        discovery?.stopAdvertising()
                        withContext(Dispatchers.IO) { receiver.close() }
                    }
                }
            }.onFailure { error ->
                receiverStatus = "Could not start receiver: ${error.message ?: "unknown error"}"
            }
        }
    }

    private fun stopReceiver() {
        val receiver = activeReceiver ?: return
        activeReceiver = null
        receiverQr = null
        discovery?.stopAdvertising()
        receiverStatus = "Closing receiver…"
        activityScope.launch(Dispatchers.IO) {
            runCatching { receiver.close() }
        }
        receiverStatus = "Receiver closed. If a native receive call does not return, fully close the app before retrying."
    }

    private fun sendSelectedFiles() {
        if (isSending) return
        val invitation = scannedPayload ?: return
        val peerDeviceId = scannedDevice ?: return
        val picked = selectedFiles.toList()
        if (picked.isEmpty()) return
        val transferIds = picked.map { file ->
            pendingTransferStore.getOrCreate(peerDeviceId, file.uri.toString())
        }
        isSending = true
        transferStatus = "Preparing ${picked.size} file(s) and connecting securely…"
        transferProgress = null
        activeFileLabel = null
        activityScope.launch {
            try {
                runCatching {
                    withContext(Dispatchers.IO) {
                        transferEngine.sendFiles(invitation, picked.map { it.uri }, transferIds)
                    }
                }.onSuccess { result ->
                    picked.forEachIndexed { index, file ->
                        val id = transferIds[index].toString()
                        if (result.sent.any { it.transferId == id }) {
                            pendingTransferStore.complete(peerDeviceId, file.uri.toString())
                        }
                    }
                    transferStatus = describeBatch("Sent", result)
                }.onFailure { error ->
                    transferStatus = "Send failed: ${error.message ?: "unknown error"}. Retry will reuse the same transfer IDs."
                }
            } finally {
                isSending = false
            }
        }
    }

    private fun openReceivedFile(path: String) {
        runCatching { startActivity(receivedFileActions.openIntent(path)) }
            .onFailure { error ->
                transferStatus = if (error is ActivityNotFoundException) {
                    "No app can open this file type. Use Share file instead."
                } else {
                    "Could not open the received file: ${error.message ?: "unknown error"}"
                }
            }
    }

    private fun shareReceivedFile(path: String) {
        runCatching {
            val share = Intent.createChooser(receivedFileActions.shareIntent(path), "Share received file")
            startActivity(share)
        }.onFailure { error ->
            transferStatus = "Could not share the received file: ${error.message ?: "unknown error"}"
        }
    }

    private fun requestApproval(title: String, message: String): Boolean {
        if (isFinishing || isDestroyed) return false
        val latch = CountDownLatch(1)
        val approved = AtomicBoolean(false)
        runOnUiThread {
            if (isFinishing || isDestroyed) {
                latch.countDown()
            } else {
                AlertDialog.Builder(this)
                    .setTitle(title)
                    .setMessage(message)
                    .setPositiveButton("Approve") { _: DialogInterface, _: Int ->
                        approved.set(true)
                        latch.countDown()
                    }
                    .setNegativeButton("Reject") { _: DialogInterface, _: Int ->
                        latch.countDown()
                    }
                    .setOnCancelListener { latch.countDown() }
                    .show()
            }
        }
        return try {
            latch.await(2, TimeUnit.MINUTES) && approved.get()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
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

    private fun describeResult(prefix: String, result: TransferResult): String =
        "$prefix ${result.bytesTransferred} bytes" +
            (result.peerDeviceId?.let { " with device $it" } ?: "") +
            (result.sha256?.let { "\nSHA-256: $it" } ?: "") +
            (result.path?.let { "\nSaved at: $it" } ?: "")

    private fun describeBatch(prefix: String, result: BatchReceiveResult): String {
        val totalBytes = result.files.sumOf { it.bytesTransferred }
        val lines = mutableListOf(
            "$prefix ${result.files.size} file(s), $totalBytes bytes" +
                (result.peerDeviceId?.let { " from device $it" } ?: "")
        )
        result.files.forEach { file ->
            file.path?.let { lines.add("Saved: ${file.fileName ?: it}") }
        }
        result.rejected.forEach { rejected ->
            lines.add("Declined: ${rejected.fileName} (${rejected.reason})")
        }
        return lines.joinToString("\n")
    }

    private fun describeBatch(prefix: String, result: org.tomos.transfer.engine.BatchSendResult): String {
        val totalBytes = result.sent.sumOf { it.bytesSent }
        val lines = mutableListOf("$prefix ${result.sent.size} file(s), $totalBytes bytes")
        result.rejected.forEach { rejected ->
            lines.add("Declined by peer: ${rejected.fileName} (${rejected.reason})")
        }
        return lines.joinToString("\n")
    }

    override fun onDestroy() {
        discovery?.close()
        discovery = null
        val receiver = activeReceiver
        activeReceiver = null
        Thread {
            runCatching { receiver?.close() }
            runCatching { transferEngine.close() }
        }.start()
        activityScope.cancel()
        super.onDestroy()
    }
}
