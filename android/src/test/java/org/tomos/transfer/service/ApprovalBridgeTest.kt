package org.tomos.transfer.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class ApprovalBridgeTest {
    @Test
    fun answerReleasesTheWaitingCall() {
        val bridge = ApprovalBridge(timeoutMillis = 5_000)
        val approved = AtomicBoolean(false)
        val started = CountDownLatch(1)
        val worker = Thread {
            started.countDown()
            approved.set(bridge.request("Accept file?", "photo.jpg"))
        }
        worker.start()
        started.await(2, TimeUnit.SECONDS)
        val prompt = waitForPrompt(bridge)
        bridge.answer(prompt.id, true)
        worker.join(5_000)
        assertTrue(approved.get())
        assertNull(bridge.prompt.value)
        assertEquals(false, worker.isAlive)
    }

    @Test
    fun declinedPromptIsNotApproved() {
        val bridge = ApprovalBridge(timeoutMillis = 5_000)
        val approved = AtomicBoolean(true)
        val worker = Thread { approved.set(bridge.request("Accept file?", "photo.jpg")) }
        worker.start()
        val prompt = waitForPrompt(bridge)
        bridge.answer(prompt.id, false)
        worker.join(5_000)
        assertFalse(approved.get())
    }

    @Test
    fun unansweredPromptTimesOutAndDeclines() {
        val bridge = ApprovalBridge(timeoutMillis = 50)
        assertFalse(bridge.request("Accept file?", "photo.jpg"))
    }

    @Test
    fun staleAnswerIsIgnored() {
        val bridge = ApprovalBridge(timeoutMillis = 5_000)
        val worker = Thread { bridge.request("Accept file?", "photo.jpg") }
        worker.start()
        val prompt = waitForPrompt(bridge)
        bridge.answer(prompt.id + 99, true)
        bridge.answer(prompt.id, true)
        worker.join(5_000)
        assertFalse(worker.isAlive)
    }

    private fun waitForPrompt(bridge: ApprovalBridge): ApprovalPrompt {
        val deadline = System.currentTimeMillis() + 2_000
        while (System.currentTimeMillis() < deadline) {
            bridge.prompt.value?.let { return it }
            Thread.sleep(5)
        }
        error("No approval prompt appeared")
    }
}
