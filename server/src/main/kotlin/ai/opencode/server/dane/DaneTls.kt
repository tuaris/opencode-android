package ai.opencode.server.dane

import ai.opencode.core.dependencies.dependency
import ai.opencode.core.log.AppLog
import ai.opencode.server.OpenCodeServer
import java.security.KeyStore
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.HttpUrl
import okhttp3.Interceptor
import okhttp3.OkHttpClient

/** Installs DANE-first TLS validation into an OkHttp client. */
object DaneTls {
    internal val store: InMemoryDaneTlsaStore = InMemoryDaneTlsaStore()

    private val trustManager: X509TrustManager by lazy {
        DaneTrustManager(defaultTrustManager(), store)
    }

    private val hostnameVerifier = DaneHostnameVerifier(store)

    private val socketFactory: SSLSocketFactory by lazy {
        val context = SSLContext.getInstance("TLS")
        context.init(null, arrayOf<TrustManager>(trustManager), null)
        context.socketFactory
    }

    private val interceptor = Interceptor { chain ->
        val request = chain.request()
        val url = request.url
        if (isTLS(url)) {
            val records = ensureBlocking(url.host, url.port)
            AppLog.network.debug { "DANE TLSA lookup: records=${records.size}" }
        }
        chain.proceed(request)
    }

    fun install(builder: OkHttpClient.Builder): OkHttpClient.Builder =
        builder
            .addInterceptor(interceptor)
            .sslSocketFactory(socketFactory, trustManager)
            .hostnameVerifier(hostnameVerifier)

    suspend fun prefetch(server: OpenCodeServer) {
        prefetch(server.endpoint("/") ?: return)
    }

    suspend fun prefetch(url: HttpUrl) {
        if (!isTLS(url)) return
        val resolver = dependency(DaneTlsaClient)
        store.recordsOrLookup(url.host, url.port) { resolver.resolve(url.host, url.port) }
    }

    internal fun ensureBlocking(host: String, port: Int): List<DaneTlsaRecord> = runBlocking {
        val resolver = dependency(DaneTlsaClient)
        withTimeoutOrNull(RESOLVE_TIMEOUT_MILLIS) {
            store.recordsOrLookup(host, port) { resolver.resolve(host, port) }
        } ?: emptyList()
    }

    fun clear() {
        store.clear()
    }

    private fun isTLS(url: HttpUrl): Boolean = url.isHttps || url.scheme == "wss"

    private fun defaultTrustManager(): X509TrustManager {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        return factory.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    private const val RESOLVE_TIMEOUT_MILLIS = 3_000L
}
