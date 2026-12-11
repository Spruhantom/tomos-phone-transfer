package org.tomos.transfer

import android.content.ActivityNotFoundException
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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.collectAsState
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
import org.tomos.transfer.engine.PendingTransferStore
import org.tomos.transfer.engine.TransferProgress
import org.tomos.transfer.pairing.PairingQrParser
import org.tomos.transfer.pairing.NearbyInvitationMatcher
import org.tomos.transfer.service.ReceivedItem
import org.tomos.transfer.service.TransferService
import org.tomos.transfer.service.TransferSession
import org.tomos.transfer.transfer.ReceivedFileActions

private const val MAX_PICKED_FILES = 100

private data class PickedFile(val uri: Uri, val name: String)

class MainActivity : ComponentActivity() {
    private var identityStatus by mutableStateOf("Preparing secure device identity…")
    private var pairingStatus by mutableStateOf("Scan another device's QR code, or create a receiver QR code.")
    private var scannedDevice by mutableStateOf<String?>(null)
    private var scannedPayload by mutableStateOf<String?>(null)
    private val selectedFiles = mutableStateListOf<PickedFile>()
    private val receivedFiles = mutableStateListOf<ReceivedItem>()
    private var activeFileLabel by mutableStateOf<String?>(null)
    private var receiverQr by mutableStateOf<Bitmap?>(null)
    private var receiverQrPayload by mutableStateOf<String?>(null)
    private var receiverStatus by mutableStateOf("Not receiving")
    private var transferStatus by mutableStateOf("No transfer started")
    private var transferProgress by mutableStateOf<TransferProgress?>(null)
    private var isSending by mutableStateOf(false)
    private var isReceiving by mutableStateOf(false)
    private lateinit var pendingTransferStore: PendingTransferStore
    private val nearbyDevices = mutableStateListOf<NearbyTransferDevice>()
    private var selectedNearbyDevice by mutableStateOf<NearbyTransferDevice?>(null)
    private val activityScope = MainScope()
    private val receivedFileActions by lazy { ReceivedFileActions.forContext(this) }
    private var discovery: AndroidDiscovery? = null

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
                val approvalPrompt by TransferSession.approvals.prompt.collectAsState()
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
                                            enabled = !isReceiving
                                        ) { Text("Create receive QR") }
                                        OutlinedButton(
                                            onClick = { stopReceiver() },
                                            enabled = isReceiving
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
                approvalPrompt?.let { question ->
                    AlertDialog(
                        onDismissRequest = { TransferSession.approvals.answer(question.id, false) },
                        title = { Text(question.title) },
                        text = { Text(question.message) },
                        confirmButton = {
                            TextButton(
                                onClick = { TransferSession.approvals.answer(question.id, true) }
                            ) { Text("Approve") }
                        },
                        dismissButton = {
                            TextButton(
                                onClick = { TransferSession.approvals.answer(question.id, false) }
                            ) { Text("Reject") }
                        }
                    )
                }
            }
        }

        activityScope.launch {
            TransferSession.state.collect { state ->
                identityStatus = state.identityStatus
                receiverStatus = state.receiverStatus
                transferStatus = state.transferStatus
                transferProgress = state.progress
                activeFileLabel = state.activeFile
                isSending = state.isSending
                isReceiving = state.isReceiving
                receivedFiles.clear()
                receivedFiles.addAll(state.receivedFiles)
                val payload = state.pairingPayload
                if (payload == null) {
                    receiverQrPayload = null
                    receiverQr = null
                } else if (receiverQrPayload != payload) {
                    receiverQrPayload = payload
                    val bitmap = withContext(Dispatchers.Default) {
                        runCatching {
                            BarcodeEncoder().encodeBitmap(payload, BarcodeFormat.QR_CODE, 720, 720)
                        }.getOrNull()
                    }
                    receiverQr = bitmap
                }
            }
        }
    }

    private fun startReceiver() {
        TransferService.startReceiver(this)
    }

    private fun stopReceiver() {
        TransferService.stopReceiver(this)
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
        TransferService.send(this, invitation, peerDeviceId, picked.map { it.uri }, transferIds)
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

    override fun onDestroy() {
        discovery?.close()
        discovery = null
        activityScope.cancel()
        super.onDestroy()
    }
}
