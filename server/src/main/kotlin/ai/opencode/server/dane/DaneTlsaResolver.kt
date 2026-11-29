package ai.opencode.server.dane

/** Resolves the TLSA RRset for a host and port. */
interface DaneTlsaResolver {
    suspend fun resolve(host: String, port: Int): List<DaneTlsaRecord>
}
