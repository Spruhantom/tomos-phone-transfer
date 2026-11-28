package org.tomos.transfer.discovery

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo

data class NearbyTransferDevice(
    val serviceName: String,
    val host: String,
    val port: Int,
    val deviceId: String?
)

/**
 * Android DNS-SD discovery and advertising for _tomos-transfer._tcp.
 *
 * Discovery records are untrusted hints. A QR invitation and the Rust
 * certificate-pinning/Ed25519 authentication flow remain mandatory.
 */
class AndroidDiscovery(
    context: Context,
    private val onDevice: (NearbyTransferDevice) -> Unit,
    private val onDeviceLost: (String) -> Unit = {}
) {
    private val manager = context.applicationContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    @Volatile private var discoveryListener: NsdManager.DiscoveryListener? = null
    @Volatile private var registrationListener: NsdManager.RegistrationListener? = null
    private val resolvingServices = mutableSetOf<String>()
    private val resolvedDevices = mutableMapOf<String, NearbyTransferDevice>()

    @Synchronized
    fun start() {
        if (discoveryListener != null) return
        val discovery = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) = Unit
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                synchronized(this@AndroidDiscovery) { discoveryListener = null }
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                synchronized(this@AndroidDiscovery) { discoveryListener = null }
            }
            override fun onDiscoveryStopped(serviceType: String) {
                synchronized(this@AndroidDiscovery) { discoveryListener = null }
            }
            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (serviceInfo.serviceType.trimEnd('.') != SERVICE_TYPE.trimEnd('.')) return
                resolve(serviceInfo)
            }
            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                val name = serviceInfo.serviceName
                synchronized(this@AndroidDiscovery) {
                    resolvingServices.remove(name)
                    resolvedDevices.remove(name)
                }
                onDeviceLost(name)
            }
        }
        discoveryListener = discovery
        try {
            manager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discovery)
        } catch (failure: RuntimeException) {
            discoveryListener = null
            throw failure
        }
    }

    /**
     * Advertises the currently active receiver. This never conveys trust:
     * clients must still scan and validate the receiver's one-time QR code.
     */
    @Synchronized
    fun startAdvertising(port: Int, deviceId: String? = null) {
        require(port in 1..65535) { "Invalid TomOS Transfer discovery port" }
        if (registrationListener != null) return

        val service = NsdServiceInfo().apply {
            serviceName = "TomOS Transfer"
            serviceType = SERVICE_TYPE
            setPort(port)
            deviceId?.takeIf { it.isNotBlank() }?.let {
                setAttribute("device_id", it.take(255))
            }
        }
        val registration = object : NsdManager.RegistrationListener {
            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                synchronized(this@AndroidDiscovery) {
                    if (registrationListener === this) registrationListener = null
                }
            }
            override fun onServiceRegistered(serviceInfo: NsdServiceInfo) = Unit
            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {
                synchronized(this@AndroidDiscovery) {
                    if (registrationListener === this) registrationListener = null
                }
            }
            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = Unit
        }
        registrationListener = registration
        try {
            manager.registerService(service, NsdManager.PROTOCOL_DNS_SD, registration)
        } catch (failure: RuntimeException) {
            registrationListener = null
            throw failure
        }
    }

    @Suppress("DEPRECATION")
    private fun resolve(info: NsdServiceInfo) {
        val name = info.serviceName
        synchronized(this) {
            if (discoveryListener == null || !resolvingServices.add(name)) return
        }
        // Use the stable resolver on all supported Android versions. The
        // callback-based resolver's unregister API requires newer extensions.
        try {
            manager.resolveService(info, object : NsdManager.ResolveListener {
                override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                    synchronized(this@AndroidDiscovery) { resolvingServices.remove(name) }
                }
                override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                    val device = createDevice(serviceInfo) ?: run {
                        synchronized(this@AndroidDiscovery) { resolvingServices.remove(name) }
                        return
                    }
                    val publish = synchronized(this@AndroidDiscovery) {
                        resolvingServices.remove(name)
                        if (discoveryListener != null) {
                            resolvedDevices[name] = device
                            true
                        } else {
                            false
                        }
                    }
                    if (publish) onDevice(device)
                }
            })
        } catch (failure: RuntimeException) {
            synchronized(this) { resolvingServices.remove(name) }
        }
    }

    @Suppress("DEPRECATION")
    private fun createDevice(info: NsdServiceInfo): NearbyTransferDevice? {
        val host = info.host?.hostAddress ?: return null
        val deviceId = runCatching {
            info.attributes["device_id"]?.toString(Charsets.UTF_8)
        }.getOrNull()
        return NearbyTransferDevice(info.serviceName, host, info.port, deviceId)
    }

    @Synchronized
    fun stopAdvertising() {
        registrationListener?.let { listener ->
            runCatching { manager.unregisterService(listener) }
        }
        registrationListener = null
    }

    fun stop() {
        val lostNames: List<String>
        synchronized(this) {
            discoveryListener?.let { listener ->
                runCatching { manager.stopServiceDiscovery(listener) }
            }
            discoveryListener = null
            resolvingServices.clear()
            lostNames = resolvedDevices.keys.toList()
            resolvedDevices.clear()
        }
        lostNames.forEach(onDeviceLost)
    }

    fun close() {
        stop()
        stopAdvertising()
    }

    companion object {
        private const val SERVICE_TYPE = "_tomos-transfer._tcp."
    }
}
