package ai.opencode.server.dane

import ai.opencode.core.dependencies.DependencyKey
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

private data class DaneTlsaCacheEntry(
    val records: List<DaneTlsaRecord>,
    val freshUntil: Long,
    val staleUntil: Long,
    val retryAt: Long,
)

/** Short-lived TLSA cache for one host and port. */
interface DaneTlsaStore {
    fun records(host: String, port: Int): List<DaneTlsaRecord>
    fun put(host: String, port: Int, records: List<DaneTlsaRecord>, ttlSeconds: Long)
    fun putAbsent(host: String, port: Int, ttlSeconds: Long)
    suspend fun recordsOrLookup(
        host: String,
        port: Int,
        lookup: suspend () -> DaneLookupResult,
    ): List<DaneTlsaRecord>
    fun clear()

    companion object Key : DependencyKey<DaneTlsaStore> {
        override val liveValue: DaneTlsaStore by lazy { InMemoryDaneTlsaStore() }
        override val testValue: DaneTlsaStore get() = InMemoryDaneTlsaStore()
    }
}

class InMemoryDaneTlsaStore(
    private val now: () -> Long = System::currentTimeMillis,
) : DaneTlsaStore {
    private val entries = ConcurrentHashMap<String, DaneTlsaCacheEntry>()
    private val locks = ConcurrentHashMap<String, Mutex>()

    override fun records(host: String, port: Int): List<DaneTlsaRecord> =
        live(key(host, port))?.records ?: emptyList()

    override fun put(host: String, port: Int, records: List<DaneTlsaRecord>, ttlSeconds: Long) {
        put(cacheKey = key(host, port), records = records, ttlSeconds = ttlSeconds)
    }

    override fun putAbsent(host: String, port: Int, ttlSeconds: Long) {
        put(cacheKey = key(host, port), records = emptyList(), ttlSeconds = ttlSeconds)
    }

    override suspend fun recordsOrLookup(
        host: String,
        port: Int,
        lookup: suspend () -> DaneLookupResult,
    ): List<DaneTlsaRecord> {
        val cacheKey = key(host, port)
        live(cacheKey)?.let { if (it.freshUntil > now() || it.retryAt > now()) return it.records }
        val mutex = locks.computeIfAbsent(cacheKey) { Mutex() }
        return mutex.withLock {
            live(cacheKey)?.let {
                if (it.freshUntil > now() || it.retryAt > now()) return@withLock it.records
            }
            when (val result = lookup()) {
                is DaneLookupResult.Records -> {
                    put(cacheKey, result.records, result.ttlSeconds)
                    result.records
                }
                is DaneLookupResult.NoRecords -> {
                    put(cacheKey, emptyList(), result.ttlSeconds)
                    emptyList()
                }
                DaneLookupResult.Error -> {
                    cacheFailure(cacheKey)
                    live(cacheKey)?.records ?: emptyList()
                }
            }
        }
    }

    override fun clear() {
        entries.clear()
        locks.clear()
    }

    private fun put(cacheKey: String, records: List<DaneTlsaRecord>, ttlSeconds: Long) {
        val current = now()
        val freshUntil = current + ttlSeconds.coerceAtLeast(0L) * 1000L
        entries[cacheKey] = DaneTlsaCacheEntry(
            records = records,
            freshUntil = freshUntil,
            staleUntil = freshUntil + STALE_WINDOW_MILLIS,
            retryAt = current,
        )
    }

    private fun cacheFailure(cacheKey: String) {
        val current = now()
        val retryAt = current + FAILURE_RETRY_MILLIS
        val existing = entries[cacheKey]
        val staleUntil = maxOf(existing?.staleUntil ?: retryAt, retryAt)
        entries[cacheKey] = existing?.copy(retryAt = retryAt, staleUntil = staleUntil) ?: DaneTlsaCacheEntry(
            records = emptyList(),
            freshUntil = current,
            staleUntil = retryAt,
            retryAt = retryAt,
        )
    }

    private fun live(cacheKey: String): DaneTlsaCacheEntry? {
        val entry = entries[cacheKey] ?: return null
        if (entry.staleUntil > now()) return entry
        entries.remove(cacheKey, entry)
        return null
    }

    private fun key(host: String, port: Int): String = "${host.lowercase()}:$port"

    private companion object {
        const val STALE_WINDOW_MILLIS = 3_600_000L
        const val FAILURE_RETRY_MILLIS = 15_000L
    }
}
