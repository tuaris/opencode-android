package ai.opencode.server.dane

import ai.opencode.core.dependencies.AppContext
import ai.opencode.core.dependencies.DependencyKey
import ai.opencode.core.dependencies.dependency

/** The TLSA lookup service. */
interface DaneTlsaClient : DaneTlsaResolver {
    companion object Key : DependencyKey<DaneTlsaClient> {
        override val liveValue: DaneTlsaClient by lazy {
            AndroidDaneTlsaResolver(dependency(AppContext))
        }

        override val testValue: DaneTlsaClient = object : DaneTlsaClient {
            override suspend fun resolve(host: String, port: Int): DaneLookupResult =
                DaneLookupResult.NoRecords(DaneLookupResult.DEFAULT_ABSENT_TTL_SECONDS)
        }
    }
}
