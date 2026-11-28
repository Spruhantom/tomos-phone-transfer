package org.tomos.transfer.pairing

import org.tomos.transfer.discovery.NearbyTransferDevice

/**
 * Binds a user-selected DNS-SD discovery hint to the independently scanned
 * invitation. Discovery is never trusted on its own; the QR invitation and
 * native TLS/device authentication remain mandatory.
 */
object NearbyInvitationMatcher {
    fun mismatch(invitation: ScannedInvitation, nearby: NearbyTransferDevice): String? {
        if (!invitation.host.equals(nearby.host, ignoreCase = true)) {
            return "The QR address does not match the selected nearby device."
        }
        if (invitation.port != nearby.port) {
            return "The QR port does not match the selected nearby device."
        }
        val advertisedDeviceId = nearby.deviceId?.takeIf { it.isNotBlank() }
        if (advertisedDeviceId != null &&
            !invitation.deviceId.equals(advertisedDeviceId, ignoreCase = true)
        ) {
            return "The QR device identity does not match the selected nearby device."
        }
        return null
    }
}
