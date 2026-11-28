package org.tomos.transfer.pairing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.tomos.transfer.discovery.NearbyTransferDevice

class NearbyInvitationMatcherTest {
    private val invitation = ScannedInvitation(
        deviceId = "9f9a7b8c-1234-4cde-8abc-1234567890ab",
        host = "192.168.1.20",
        port = 43120,
        tlsFingerprint = "a".repeat(64),
        expiresAt = 1_900_000_000,
        token = "one-time-token",
        encodedPayload = "tomos-transfer://pair/example"
    )

    @Test
    fun acceptsMatchingNearbyRecord() {
        assertNull(NearbyInvitationMatcher.mismatch(invitation, nearby()))
    }

    @Test
    fun rejectsAddressMismatch() {
        assertEquals(
            "The QR address does not match the selected nearby device.",
            NearbyInvitationMatcher.mismatch(invitation, nearby(host = "192.168.1.21"))
        )
    }

    @Test
    fun rejectsPortMismatch() {
        assertEquals(
            "The QR port does not match the selected nearby device.",
            NearbyInvitationMatcher.mismatch(invitation, nearby(port = 43121))
        )
    }

    @Test
    fun rejectsAdvertisedIdentityMismatch() {
        assertEquals(
            "The QR device identity does not match the selected nearby device.",
            NearbyInvitationMatcher.mismatch(
                invitation,
                nearby(deviceId = "11111111-1111-4111-8111-111111111111")
            )
        )
    }

    @Test
    fun allowsOlderDiscoveryRecordsWithoutIdentityMetadata() {
        assertNull(NearbyInvitationMatcher.mismatch(invitation, nearby(deviceId = null)))
    }

    private fun nearby(
        host: String = "192.168.1.20",
        port: Int = 43120,
        deviceId: String? = invitation.deviceId
    ) = NearbyTransferDevice(
        serviceName = "TomOS Transfer",
        host = host,
        port = port,
        deviceId = deviceId
    )
}
