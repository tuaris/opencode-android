package ai.opencode.server.dane

import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Cache state for one host and port. */
sealed interface DaneTlsaState {
    data object Missing : DaneTlsaState
    data class Absent(val expiresAt: Long) : DaneTlsaState
    data class Present(val records: List<DaneTlsaRecord>, val expiresAt: Long) : DaneTlsaState
}

/** Short-lived TLSA cache for one host and port. */
interface DaneTlsaStore {
    fun state(host: String, port: Int): DaneTlsaState
    fun records(host: String, port: Int): List<DaneTlsaRecord>
    fun put(host: String, port: Int, records: List<DaneTlsaRecord>, ttlSeconds: Long)
    fun putAbsent(host: String, port: Int, ttlSeconds: Long)
    fun clear()
}

class InMemoryDaneTlsaStore(
    private val now: () -> Long = System::currentTimeMillis,
) : DaneTlsaStore {
    private val entries = ConcurrentHashMap<String, DaneTlsaState>()
    private val locks = ConcurrentHashMap<String, Mutex>()

    override fun state(host: String, port: Int): DaneTlsaState {
        val key = key(host, port)
        return when (val state: DaneTlsaState? = entries[key]) {
            is DaneTlsaState.Present ->
                if (state.expiresAt > now()) state else DaneTlsaState.Missing.also { entries.remove(key) }
            is DaneTlsaState.Absent ->
                if (state.expiresAt > now()) state else DaneTlsaState.Missing.also { entries.remove(key) }
            DaneTlsaState.Missing -> DaneTlsaState.Missing
            null -> DaneTlsaState.Missing
        }
    }

    override fun records(host: String, port: Int): List<DaneTlsaRecord> =
        (state(host, port) as? DaneTlsaState.Present)?.records ?: emptyList()

    override fun put(host: String, port: Int, records: List<DaneTlsaRecord>, ttlSeconds: Long) {
        entries[key(host, port)] = DaneTlsaState.Present(records, now() + ttlSeconds * 1000)
    }

    override fun putAbsent(host: String, port: Int, ttlSeconds: Long) {
        entries[key(host, port)] = DaneTlsaState.Absent(now() + ttlSeconds * 1000)
    }

    override fun clear() {
        entries.clear()
        locks.clear()
    }

    suspend fun recordsOrLookup(
        host: String,
        port: Int,
        lookup: suspend () -> DaneLookupResult,
    ): List<DaneTlsaRecord> {
        when (val state = state(host, port)) {
            is DaneTlsaState.Present -> return state.records
            is DaneTlsaState.Absent -> return emptyList()
            DaneTlsaState.Missing -> Unit
        }
        val mutex = locks.computeIfAbsent(key(host, port)) { Mutex() }
        return mutex.withLock {
            when (val state = state(host, port)) {
                is DaneTlsaState.Present -> state.records
                is DaneTlsaState.Absent -> emptyList()
                DaneTlsaState.Missing -> when (val result = lookup()) {
                    is DaneLookupResult.Records -> {
                        put(host, port, result.records, result.ttlSeconds)
                        result.records
                    }
                    is DaneLookupResult.NoRecords -> {
                        putAbsent(host, port, result.ttlSeconds)
                        emptyList()
                    }
                    DaneLookupResult.Error -> emptyList()
                }
            }
        }
    }

    private fun key(host: String, port: Int): String = "${host.lowercase()}:$port"
}
