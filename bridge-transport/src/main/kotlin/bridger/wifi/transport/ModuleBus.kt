package bridger.wifi.transport

import bridger.wifi.core.JsonValue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/** A message travelling between in-process network modules. */
data class BusEnvelope(
    val id: String,
    val topic: String,
    val source: String,
    val timestampMs: Long,
    val payload: JsonValue
)

/**
 * Low-latency in-process module bus.
 *
 * - [publish] is non-blocking: envelopes go into a bounded queue drained by a
 *   single dispatcher thread, preserving per-bus ordering.
 * - [publishDirect] dispatches synchronously on the caller thread for the
 *   hot path (no queue hop, no serialisation).
 * - Overflow drops the oldest envelope and increments [dropped] so a slow
 *   subscriber can never stall the bridge (bounded backpressure).
 */
class ModuleBus(
    val name: String,
    queueCapacity: Int = 4096
) {
    fun interface Listener {
        fun onEnvelope(envelope: BusEnvelope)
    }

    private data class Subscription(val topic: String, val listener: Listener)

    private val subscriptions = CopyOnWriteArrayList<Subscription>()
    private val queue = LinkedBlockingQueue<BusEnvelope>(queueCapacity)
    private val dispatcher: Thread
    @Volatile private var running = true

    val published = AtomicLong(0)
    val delivered = AtomicLong(0)
    val dropped = AtomicLong(0)
    private val idCounter = AtomicLong(0)

    init {
        dispatcher = Thread({
            while (running) {
                try {
                    val envelope = queue.poll(200, TimeUnit.MILLISECONDS) ?: continue
                    dispatch(envelope)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                } catch (e: Exception) {
                    // A misbehaving subscriber must not kill the bus.
                }
            }
        }, "bus-$name").apply {
            isDaemon = true
            start()
        }
    }

    fun subscribe(topic: String, listener: Listener): AutoCloseable {
        val sub = Subscription(topic, listener)
        subscriptions.add(sub)
        return AutoCloseable { subscriptions.remove(sub) }
    }

    /** Subscribe to every topic. */
    fun subscribeAll(listener: Listener): AutoCloseable = subscribe("*", listener)

    fun publish(topic: String, source: String, payload: JsonValue): BusEnvelope {
        val envelope = BusEnvelope(
            id = "${name}-${idCounter.incrementAndGet()}",
            topic = topic,
            source = source,
            timestampMs = System.currentTimeMillis(),
            payload = payload
        )
        published.incrementAndGet()
        if (!queue.offer(envelope)) {
            queue.poll() // drop oldest
            dropped.incrementAndGet()
            queue.offer(envelope)
        }
        return envelope
    }

    fun publishDirect(topic: String, source: String, payload: JsonValue): BusEnvelope {
        val envelope = BusEnvelope(
            id = "${name}-${idCounter.incrementAndGet()}",
            topic = topic,
            source = source,
            timestampMs = System.currentTimeMillis(),
            payload = payload
        )
        published.incrementAndGet()
        dispatch(envelope)
        return envelope
    }

    private fun dispatch(envelope: BusEnvelope) {
        for (sub in subscriptions) {
            if (sub.topic == "*" || sub.topic == envelope.topic) {
                try {
                    sub.listener.onEnvelope(envelope)
                    delivered.incrementAndGet()
                } catch (e: Exception) {
                    // isolate subscriber failures
                }
            }
        }
    }

    fun close() {
        running = false
        dispatcher.interrupt()
    }
}

/** Rolling latency / throughput counters for a secure link. */
class LinkStats {
    val recordsSent = AtomicLong(0)
    val recordsReceived = AtomicLong(0)
    val bytesSent = AtomicLong(0)
    val bytesReceived = AtomicLong(0)
    val reconnects = AtomicLong(0)
    val authFailures = AtomicLong(0)
    @Volatile var connected: Boolean = false
    @Volatile var lastError: String? = null
    @Volatile var lastRttMicros: Long = -1
    @Volatile var sessionId: String? = null
    @Volatile var peer: String? = null
    @Volatile var handshakeMs: Long = -1

    private val rttWindow = ArrayDeque<Long>()
    private val rttLock = Any()

    fun recordRtt(micros: Long) {
        lastRttMicros = micros
        synchronized(rttLock) {
            rttWindow.addLast(micros)
            while (rttWindow.size > 64) rttWindow.removeFirst()
        }
    }

    fun averageRttMicros(): Long = synchronized(rttLock) {
        if (rttWindow.isEmpty()) -1 else rttWindow.sum() / rttWindow.size
    }

    fun rttSamples(): List<Long> = synchronized(rttLock) { rttWindow.toList() }

    fun toJson(): JsonValue.Obj = bridger.wifi.core.jsonObject(
        "connected" to connected,
        "sessionId" to sessionId,
        "peer" to peer,
        "recordsSent" to recordsSent.get(),
        "recordsReceived" to recordsReceived.get(),
        "bytesSent" to bytesSent.get(),
        "bytesReceived" to bytesReceived.get(),
        "reconnects" to reconnects.get(),
        "authFailures" to authFailures.get(),
        "handshakeMs" to handshakeMs,
        "lastRttMicros" to lastRttMicros,
        "averageRttMicros" to averageRttMicros(),
        "lastError" to lastError
    )
}
