package ai.opencode.server.dane

/** A TLSA lookup outcome. */
sealed interface DaneLookupResult {
    /** TLSA records with the RRset TTL in seconds. */
    data class Records(val records: List<DaneTlsaRecord>, val ttlSeconds: Long) : DaneLookupResult

    /** A definitive empty answer, such as NXDOMAIN or NOERROR with no TLSA records. */
    data class NoRecords(val ttlSeconds: Long) : DaneLookupResult

    /** A transient or malformed answer; callers must not replace good cache entries with it. */
    data object Error : DaneLookupResult

    companion object {
        const val DEFAULT_TTL_SECONDS = 60L
        const val DEFAULT_ABSENT_TTL_SECONDS = 60L
    }
}

/** Resolves the TLSA RRset for a host and port. */
interface DaneTlsaResolver {
    suspend fun resolve(host: String, port: Int): DaneLookupResult
}
