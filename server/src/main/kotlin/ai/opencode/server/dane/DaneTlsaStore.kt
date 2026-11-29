package ai.opencode.server.dane

import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap

/** Short-lived TLSA records for one host and port. */
interface DaneTlsaStore {
    fun records(host: String, port: Int): List<DaneTlsaRecord>
    fun put(host: String, port: Int, records: List<DaneTlsaRecord>)
    fun clear()
}

class InMemoryDaneTlsaStore(private val ttlMillis: Long = 60_000) : DaneTlsaStore {
    private class Entry(val records: List<DaneTlsaRecord>, val expiresAt: Long)

    private val entries = ConcurrentHashMap<String, Entry>()

    override fun records(host: String, port: Int): List<DaneTlsaRecord> {
        val entry = entries[key(host, port)] ?: return emptyList()
        if (entry.expiresAt <= System.currentTimeMillis()) {
            entries.remove(key(host, port))
            return emptyList()
        }
        return entry.records
    }

    override fun put(host: String, port: Int, records: List<DaneTlsaRecord>) {
        entries[key(host, port)] = Entry(records, System.currentTimeMillis() + ttlMillis)
    }

    override fun clear() {
        entries.clear()
    }

    private fun key(host: String, port: Int): String = "${host.lowercase()}:$port"
}

/** Maps the addresses a DNS lookup returned to the host name that produced them. */
interface DaneHostMap {
    fun record(host: String, addresses: List<InetAddress>)
    fun hostFor(address: InetAddress): String?
    fun clear()
}

class InMemoryDaneHostMap : DaneHostMap {
    private val hosts = ConcurrentHashMap<String, String>()

    override fun record(host: String, addresses: List<InetAddress>) {
        val normalized = host.lowercase()
        for (address in addresses) {
            address.hostAddress?.let { hosts[it] = normalized }
        }
    }

    override fun hostFor(address: InetAddress): String? = address.hostAddress?.let { hosts[it] }

    override fun clear() {
        hosts.clear()
    }
}
