package bridger.wifi.tests

import bridger.wifi.core.BridgeErrorCode
import bridger.wifi.core.BridgeResult
import bridger.wifi.core.JsonValue
import bridger.wifi.core.jsonObject
import bridger.wifi.testkit.Assert.assertContains
import bridger.wifi.testkit.Assert.assertEquals
import bridger.wifi.testkit.Assert.assertFalse
import bridger.wifi.testkit.Assert.assertNotNull
import bridger.wifi.testkit.Assert.assertThrows
import bridger.wifi.testkit.Assert.assertTrue
import bridger.wifi.testkit.suite
import bridger.wifi.transport.*
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import javax.crypto.AEADBadTagException

val transportCryptoSuite = suite("transport: crypto primitives") {

    test("HKDF-SHA256 matches RFC 5869 test case 1") {
        val ikm = ByteArray(22) { 0x0b }
        val salt = BridgeCrypto.unhex("000102030405060708090a0b0c")
        val info = BridgeCrypto.unhex("f0f1f2f3f4f5f6f7f8f9")
        val okm = BridgeCrypto.hkdfSha256(ikm, salt, info, 42)
        assertEquals(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            BridgeCrypto.hex(okm)
        )
    }

    test("AES-256-GCM seal/open round trip") {
        val key = BridgeCrypto.randomBytes(32)
        val nonce = BridgeCrypto.randomBytes(12)
        val aad = "header".toByteArray()
        val message = "the quick brown fox jumps over the lazy dog".toByteArray()
        val sealed = BridgeCrypto.seal(key, nonce, message, aad)
        val opened = BridgeCrypto.open(key, sealed, aad)
        assertEquals(message.toList(), opened.toList())
    }

    test("tampered ciphertext is rejected") {
        val key = BridgeCrypto.randomBytes(32)
        val sealed = BridgeCrypto.seal(key, BridgeCrypto.randomBytes(12), "secret".toByteArray(), ByteArray(0))
        sealed[sealed.size - 1] = (sealed[sealed.size - 1].toInt() xor 0x01).toByte()
        assertThrows<AEADBadTagException> { BridgeCrypto.open(key, sealed, ByteArray(0)) }
    }

    test("wrong AAD is rejected") {
        val key = BridgeCrypto.randomBytes(32)
        val sealed = BridgeCrypto.seal(key, BridgeCrypto.randomBytes(12), "secret".toByteArray(), "aad1".toByteArray())
        assertThrows<AEADBadTagException> { BridgeCrypto.open(key, sealed, "aad2".toByteArray()) }
    }

    test("wrong key is rejected") {
        val sealed = BridgeCrypto.seal(BridgeCrypto.randomBytes(32), BridgeCrypto.randomBytes(12), "x".toByteArray(), ByteArray(0))
        assertThrows<AEADBadTagException> { BridgeCrypto.open(BridgeCrypto.randomBytes(32), sealed, ByteArray(0)) }
    }

    test("constant-time compare") {
        assertTrue(BridgeCrypto.constantTimeEquals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 3)))
        assertFalse(BridgeCrypto.constantTimeEquals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 4)))
        assertFalse(BridgeCrypto.constantTimeEquals(byteArrayOf(1), byteArrayOf(1, 2)))
    }

    test("hex round trip") {
        val bytes = BridgeCrypto.randomBytes(64)
        assertEquals(bytes.toList(), BridgeCrypto.unhex(BridgeCrypto.hex(bytes)).toList())
    }

    test("passphrase derivation is deterministic and distinct") {
        val a = LinkKey.fromPassphrase("correct horse battery staple")
        val b = LinkKey.fromPassphrase("correct horse battery staple")
        val c = LinkKey.fromPassphrase("correct horse battery staplw")
        assertEquals(a.hex(), b.hex())
        assertFalse(a.hex() == c.hex())
        assertEquals(64, a.hex().length)
    }

    test("generated keys are 256-bit and unique") {
        val a = LinkKey.generate()
        val b = LinkKey.generate()
        assertEquals(32, a.bytes.size)
        assertFalse(a.hex() == b.hex())
    }

    test("session keys are directional") {
        val psk = BridgeCrypto.randomBytes(32)
        val cn = BridgeCrypto.randomBytes(32)
        val sn = BridgeCrypto.randomBytes(32)
        val keys = SessionKeys.derive(psk, cn, sn)
        assertFalse(keys.clientToServer.contentEquals(keys.serverToClient))
    }
}

val transportChannelSuite = suite("transport: framing & secure channel") {

    test("frame codec round trip") {
        val out = ByteArrayOutputStream()
        val payload = BridgeCrypto.randomBytes(1024)
        FrameCodec.write(DataOutputStream(out), payload)
        val read = FrameCodec.read(DataInputStream(ByteArrayInputStream(out.toByteArray())))
        assertNotNull(read)
        assertEquals(payload.toList(), read!!.toList())
    }

    test("frame codec rejects oversized frames") {
        val out = ByteArrayOutputStream()
        val tooBig = ByteArray(FrameCodec.MAX_FRAME_BYTES + 1)
        assertThrows<IllegalArgumentException> { FrameCodec.write(DataOutputStream(out), tooBig) }
    }

    test("frame codec returns null on EOF") {
        val read = FrameCodec.read(DataInputStream(ByteArrayInputStream(ByteArray(0))))
        assertEquals(null, read)
    }

    test("encrypted records round trip with sequence binding") {
        val key = BridgeCrypto.randomBytes(32)
        val out = ByteArrayOutputStream()
        val sender = SecureChannel(
            DataInputStream(ByteArrayInputStream(ByteArray(0))),
            DataOutputStream(out), key, key, "test-session", "peer"
        )
        sender.send(MessageType.REQUEST, "hello module".toByteArray())
        sender.send(MessageType.EVENT, "event payload".toByteArray())

        val receiver = SecureChannel(
            DataInputStream(ByteArrayInputStream(out.toByteArray())),
            DataOutputStream(ByteArrayOutputStream()), key, key, "test-session", "peer"
        )
        val r1 = receiver.receive()
        val r2 = receiver.receive()
        assertNotNull(r1); assertNotNull(r2)
        assertEquals(MessageType.REQUEST, r1!!.type)
        assertEquals("hello module", r1.payload.toString(Charsets.UTF_8))
        assertEquals(MessageType.EVENT, r2!!.type)
        assertEquals("event payload", r2.payload.toString(Charsets.UTF_8))
        assertEquals(null, receiver.receive())
    }

    test("replayed records are rejected") {
        val key = BridgeCrypto.randomBytes(32)
        val out = ByteArrayOutputStream()
        val sender = SecureChannel(
            DataInputStream(ByteArrayInputStream(ByteArray(0))),
            DataOutputStream(out), key, key, "s", "p"
        )
        sender.send(MessageType.REQUEST, "once".toByteArray())
        val bytes = out.toByteArray()
        // Same record delivered twice.
        val doubled = bytes + bytes
        val receiver = SecureChannel(
            DataInputStream(ByteArrayInputStream(doubled)),
            DataOutputStream(ByteArrayOutputStream()), key, key, "s", "p"
        )
        assertNotNull(receiver.receive())
        assertThrows<LinkReplayException> { receiver.receive() }
    }

    test("tampered records fail authentication") {
        val key = BridgeCrypto.randomBytes(32)
        val out = ByteArrayOutputStream()
        val sender = SecureChannel(
            DataInputStream(ByteArrayInputStream(ByteArray(0))),
            DataOutputStream(out), key, key, "s", "p"
        )
        sender.send(MessageType.REQUEST, "payload".toByteArray())
        val bytes = out.toByteArray()
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 0xFF).toByte()
        val receiver = SecureChannel(
            DataInputStream(ByteArrayInputStream(bytes)),
            DataOutputStream(ByteArrayOutputStream()), key, key, "s", "p"
        )
        assertThrows<LinkAuthException> { receiver.receive() }
    }

    test("wrong session key fails authentication") {
        val out = ByteArrayOutputStream()
        val sender = SecureChannel(
            DataInputStream(ByteArrayInputStream(ByteArray(0))),
            DataOutputStream(out), BridgeCrypto.randomBytes(32), BridgeCrypto.randomBytes(32), "s", "p"
        )
        sender.send(MessageType.REQUEST, "payload".toByteArray())
        val receiver = SecureChannel(
            DataInputStream(ByteArrayInputStream(out.toByteArray())),
            DataOutputStream(ByteArrayOutputStream()), BridgeCrypto.randomBytes(32), BridgeCrypto.randomBytes(32), "s", "p"
        )
        assertThrows<LinkAuthException> { receiver.receive() }
    }

    test("concurrent senders preserve wire sequence order (replay-guard regression)") {
        val key = BridgeCrypto.randomBytes(32)
        val out = ByteArrayOutputStream()
        val sender = SecureChannel(
            DataInputStream(ByteArrayInputStream(ByteArray(0))),
            DataOutputStream(out), key, key, "s", "p"
        )
        val threads = 8
        val perThread = 25
        val pool = java.util.concurrent.Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        repeat(threads) { t ->
            pool.execute {
                start.await()
                repeat(perThread) { i -> sender.send(MessageType.REQUEST, "t$t-i$i".toByteArray()) }
            }
        }
        start.countDown()
        pool.shutdown()
        assertTrue(pool.awaitTermination(15, TimeUnit.SECONDS))
        // If sequence assignment raced the write lock, records would arrive
        // out of order and receive() would throw LinkReplayException here.
        val receiver = SecureChannel(
            DataInputStream(ByteArrayInputStream(out.toByteArray())),
            DataOutputStream(ByteArrayOutputStream()), key, key, "s", "p"
        )
        var count = 0
        val payloads = HashSet<String>()
        while (true) {
            val record = receiver.receive() ?: break
            payloads.add(record.payload.toString(Charsets.UTF_8))
            count++
        }
        assertEquals(threads * perThread, count)
        assertEquals(threads * perThread, payloads.size)
    }
}

private fun echoService() = object : ModuleService {
    override fun methods() = listOf("echo", "ping", "add", "slow")
    override fun handle(method: String, params: JsonValue.Obj): BridgeResult<JsonValue> = when (method) {
        "echo" -> BridgeResult.Success(params)
        "ping" -> BridgeResult.Success(jsonObject("pong" to true))
        "add" -> BridgeResult.Success(jsonObject("sum" to ((params.int("a") ?: 0) + (params.int("b") ?: 0))))
        "slow" -> { Thread.sleep(400); BridgeResult.Success(jsonObject("done" to true)) }
        else -> BridgeResult.Failure(BridgeErrorCode.UNSUPPORTED, "no method $method")
    }
}

val transportLinkSuite = suite("transport: secure RPC link") {

    test("handshake, RPC and heartbeat latency over loopback") {
        val key = LinkKey.generate()
        val server = LinkServer(port = 0, key = key, service = echoService())
        val port = server.start()
        val client = LinkClient("127.0.0.1", port, key, clientId = "test-client")
        try {
            client.connect()
            assertTrue(client.isConnected)
            assertNotNull(client.stats.sessionId)

            val sum = client.request("add", jsonObject("a" to 2, "b" to 3)).get(5, TimeUnit.SECONDS)
            assertEquals(5, (sum as JsonValue.Obj).int("sum"))

            val echoed = client.request("echo", jsonObject("msg" to "hi")).get(5, TimeUnit.SECONDS)
            assertEquals("hi", (echoed as JsonValue.Obj).string("msg"))

            client.startHeartbeat(50)
            val deadline = System.currentTimeMillis() + 5000
            while (client.stats.lastRttMicros < 0 && System.currentTimeMillis() < deadline) Thread.sleep(20)
            assertTrue(client.stats.lastRttMicros >= 0, "heartbeat RTT should be measured")
            assertTrue(client.stats.averageRttMicros() >= 0)
            assertTrue(client.stats.handshakeMs >= 0)
        } finally {
            client.close()
            server.stop()
        }
    }

    test("server rejects wrong pre-shared key") {
        val server = LinkServer(port = 0, key = LinkKey.generate(), service = echoService())
        val port = server.start()
        val client = LinkClient("127.0.0.1", port, LinkKey.generate())
        try {
            assertThrows<LinkAuthException> { client.connect() }
        } finally {
            client.close()
            server.stop()
        }
    }

    test("events broadcast to subscribed clients") {
        val key = LinkKey.generate()
        val server = LinkServer(port = 0, key = key, service = echoService())
        val port = server.start()
        val client = LinkClient("127.0.0.1", port, key)
        val latch = CountDownLatch(1)
        var received: JsonValue? = null
        try {
            client.connect()
            client.addEventListener { topic, data ->
                if (topic == "wifi.event") { received = data; latch.countDown() }
            }
            // Wait for the server to register the connection.
            val deadline = System.currentTimeMillis() + 3000
            while (server.connectionCount == 0 && System.currentTimeMillis() < deadline) Thread.sleep(10)
            server.broadcastEvent("wifi.event", jsonObject("kind" to "scanCompleted"))
            assertTrue(latch.await(5, TimeUnit.SECONDS), "event should arrive")
            assertEquals("scanCompleted", (received as JsonValue.Obj).string("kind"))
        } finally {
            client.close()
            server.stop()
        }
    }

    test("request timeout surfaces as TimeoutException") {
        val key = LinkKey.generate()
        val server = LinkServer(port = 0, key = key, service = echoService())
        val port = server.start()
        val client = LinkClient("127.0.0.1", port, key)
        try {
            client.connect()
            val future = client.request("slow", timeoutMs = 100)
            val ex = assertThrows<ExecutionException> { future.get(3, TimeUnit.SECONDS) }
            assertTrue(ex.cause is java.util.concurrent.TimeoutException)
        } finally {
            client.close()
            server.stop()
        }
    }

    test("unknown method returns UNSUPPORTED error") {
        val key = LinkKey.generate()
        val server = LinkServer(port = 0, key = key, service = echoService())
        val port = server.start()
        val client = LinkClient("127.0.0.1", port, key)
        try {
            client.connect()
            val ex = assertThrows<ExecutionException> {
                client.request("doesNotExist").get(5, TimeUnit.SECONDS)
            }
            assertContains(ex.cause?.message ?: "", "UNSUPPORTED")
        } finally {
            client.close()
            server.stop()
        }
    }

    test("heartbeat racing concurrent requests never trips the replay guard") {
        val key = LinkKey.generate()
        val server = LinkServer(port = 0, key = key, service = echoService())
        val port = server.start()
        repeat(5) { round ->
            val client = LinkClient("127.0.0.1", port, key, clientId = "race-$round")
            try {
                client.connect()
                client.startHeartbeat(20) // aggressive heartbeat to force the race
                val futures = (1..12).map { i ->
                    client.request("add", jsonObject("a" to i, "b" to i))
                }
                for ((i, f) in futures.withIndex()) {
                    val sum = f.get(10, TimeUnit.SECONDS) as JsonValue.Obj
                    assertEquals((i + 1) * 2, sum.int("sum"))
                }
            } finally {
                client.close()
            }
        }
        server.stop()
    }
}

val transportBusSuite = suite("transport: in-process module bus") {

    test("publish delivers to topic subscribers") {
        val bus = ModuleBus("test")
        val latch = CountDownLatch(1)
        var got: BusEnvelope? = null
        bus.subscribe("wifi.scan") { env -> got = env; latch.countDown() }
        try {
            bus.publish("wifi.scan", "tester", jsonObject("n" to 1))
            assertTrue(latch.await(3, TimeUnit.SECONDS))
            assertEquals("wifi.scan", got!!.topic)
            assertEquals("tester", got!!.source)
            assertEquals(1, (got!!.payload as JsonValue.Obj).int("n"))
        } finally { bus.close() }
    }

    test("wildcard subscribers see every topic") {
        val bus = ModuleBus("test")
        val latch = CountDownLatch(2)
        bus.subscribeAll { latch.countDown() }
        try {
            bus.publish("a", "s", JsonValue.Null)
            bus.publish("b", "s", JsonValue.Null)
            assertTrue(latch.await(3, TimeUnit.SECONDS))
        } finally { bus.close() }
    }

    test("direct dispatch is synchronous") {
        val bus = ModuleBus("test")
        var seen = false
        bus.subscribe("t") { seen = true }
        try {
            bus.publishDirect("t", "s", JsonValue.Null)
            assertTrue(seen)
        } finally { bus.close() }
    }

    test("unsubscribe stops delivery") {
        val bus = ModuleBus("test")
        var count = 0
        val sub = bus.subscribe("t") { count++ }
        try {
            bus.publishDirect("t", "s", JsonValue.Null)
            sub.close()
            bus.publishDirect("t", "s", JsonValue.Null)
            assertEquals(1, count)
        } finally { bus.close() }
    }

    test("bounded queue drops oldest on overflow") {
        val bus = ModuleBus("test", queueCapacity = 4)
        // No subscribers: queue fills, overflow drops oldest.
        repeat(10) { bus.publish("t", "s", jsonObject("i" to it)) }
        assertTrue(bus.dropped.get() > 0, "overflow should be counted")
        assertEquals(10L, bus.published.get())
        bus.close()
    }

    test("misbehaving subscriber is isolated") {
        val bus = ModuleBus("test")
        val latch = CountDownLatch(1)
        bus.subscribe("t") { throw RuntimeException("boom") }
        bus.subscribe("t") { latch.countDown() }
        try {
            bus.publishDirect("t", "s", JsonValue.Null)
            assertTrue(latch.await(1, TimeUnit.SECONDS))
        } finally { bus.close() }
    }
}
