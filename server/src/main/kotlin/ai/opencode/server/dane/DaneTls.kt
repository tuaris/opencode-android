package ai.opencode.server.dane

import ai.opencode.core.dependencies.dependency
import ai.opencode.server.OpenCodeServer
import java.security.KeyStore
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.HttpUrl
import okhttp3.OkHttpClient

/** Installs DANE-first TLS validation into an OkHttp client. */
object DaneTls {
    fun install(
        builder: OkHttpClient.Builder,
        resolver: DaneTlsaClient = dependency(DaneTlsaClient),
        store: DaneTlsaStore = dependency(DaneTlsaStore),
    ): OkHttpClient.Builder {
        val recordsFor: (String, Int) -> List<DaneTlsaRecord> = { host, port ->
            ensureBlocking(store, resolver, host, port)
        }
        val trustManager = DaneTrustManager(defaultTrustManager(), store, recordsFor)
        val socketContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(trustManager), null)
        }
        return builder
            .sslSocketFactory(socketContext.socketFactory, trustManager)
            .hostnameVerifier(DaneHostnameVerifier(store, recordsFor))
    }

    suspend fun prefetch(server: OpenCodeServer) {
        prefetch(server.endpoint("/") ?: return)
    }

    suspend fun prefetch(url: HttpUrl) {
        if (!url.isHttps) return
        val resolver = dependency(DaneTlsaClient)
        val store = dependency(DaneTlsaStore)
        store.recordsOrLookup(url.host, url.port) { resolve(resolver, url.host, url.port) }
    }

    internal fun ensureBlocking(
        store: DaneTlsaStore,
        resolver: DaneTlsaClient,
        host: String,
        port: Int,
    ): List<DaneTlsaRecord> = runBlocking {
        withTimeoutOrNull(RESOLVE_TIMEOUT_MILLIS) {
            store.recordsOrLookup(host, port) { resolve(resolver, host, port) }
        } ?: store.records(host, port)
    }

    private suspend fun resolve(
        resolver: DaneTlsaClient,
        host: String,
        port: Int,
    ): DaneLookupResult = try {
        resolver.resolve(host, port)
    } catch (error: CancellationException) {
        throw error
    } catch (_: Exception) {
        DaneLookupResult.Error
    }

    private fun defaultTrustManager(): X509TrustManager {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        return factory.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    private const val RESOLVE_TIMEOUT_MILLIS = 3_000L
}
