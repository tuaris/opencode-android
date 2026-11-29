package ai.opencode.server.dane

import ai.opencode.core.dependencies.AppContext
import ai.opencode.core.dependencies.DependencyKey
import ai.opencode.core.dependencies.dependency

/** The TLSA lookup service. */
interface DaneTlsaClient {
    suspend fun resolve(host: String, port: Int): List<DaneTlsaRecord>

    companion object Key : DependencyKey<DaneTlsaClient> {
        override val liveValue: DaneTlsaClient by lazy {
            AndroidDaneTlsaResolver(dependency(AppContext))
        }

        override val testValue: DaneTlsaClient = object : DaneTlsaClient {
            override suspend fun resolve(host: String, port: Int): List<DaneTlsaRecord> = emptyList()
        }
    }
}
