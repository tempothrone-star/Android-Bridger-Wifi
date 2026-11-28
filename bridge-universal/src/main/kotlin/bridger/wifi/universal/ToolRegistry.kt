package bridger.wifi.universal

import bridger.wifi.core.Capability
import bridger.wifi.core.ToolAvailability
import bridger.wifi.core.WifiToolAdapter
import java.util.concurrent.ConcurrentHashMap

/**
 * Inventory of bridged tools with availability probing and capability-based
 * routing order. Probes are cached until [refresh] is called.
 */
class ToolRegistry(
    val adapters: List<WifiToolAdapter>,
    private val preferredTools: List<String> = emptyList()
) {
    private val cache = ConcurrentHashMap<String, ToolAvailability>()

    fun byId(id: String): WifiToolAdapter? = adapters.firstOrNull { it.descriptor.id == id }

    /** Probe every adapter (cheap executable lookups + version checks). */
    fun refresh(): List<ToolAvailability> {
        val results = adapters.map { adapter ->
            val availability = try {
                adapter.probe()
            } catch (e: Exception) {
                ToolAvailability(adapter.descriptor, false, reason = "probe failed: ${e.message}")
            }
            cache[adapter.descriptor.id] = availability
            availability
        }
        return results.sortedByDescending { it.descriptor.priority }
    }

    fun availability(): List<ToolAvailability> {
        if (cache.isEmpty()) refresh()
        return adapters.mapNotNull { cache[it.descriptor.id] }
            .sortedByDescending { it.descriptor.priority }
    }

    fun availabilityOf(id: String): ToolAvailability? = cache[id]

    /**
     * Adapters that declare [capability] and are available, in routing order:
     * explicit preferences first, then descending built-in priority.
     */
    fun routeFor(capability: Capability): List<WifiToolAdapter> {
        if (cache.isEmpty()) refresh()
        val candidates = adapters.filter { adapter ->
            capability in adapter.descriptor.capabilities &&
                cache[adapter.descriptor.id]?.available == true
        }
        return candidates.sortedWith(
            compareByDescending<WifiToolAdapter> {
                val idx = preferredTools.indexOf(it.descriptor.id)
                if (idx >= 0) 1000 - idx else -1
            }.thenByDescending { it.descriptor.priority }
        )
    }
}
