package ai.opencode.server.dane

import ai.opencode.core.dependencies.dependency
import ai.opencode.server.OpenCodeServer
import java.net.InetAddress
import java.security.KeyStore
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.CancellationException
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.OkHttpClient

/** Installs the DANE trust manager and TLSA-aware DNS into the live OkHttp pools. */
object DaneTls {
    internal val store: DaneTlsaStore = InMemoryDaneTlsaStore()
    internal val hosts: DaneHostMap = InMemoryDaneHostMap()

    private val trustManager: X509TrustManager by lazy {
        DaneTrustManager(defaultTrustManager(), store, hosts)
    }

    private val socketFactory: SSLSocketFactory by lazy {
        val context = SSLContext.getInstance("TLS")
        context.init(null, arrayOf<TrustManager>(trustManager), null)
        context.socketFactory
    }

    private val dns: Dns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            val addresses = Dns.SYSTEM.lookup(hostname)
            hosts.record(hostname, addresses)
            return addresses
        }
    }

    fun install(builder: OkHttpClient.Builder): OkHttpClient.Builder =
        builder.dns(dns).sslSocketFactory(socketFactory, trustManager)

    suspend fun prefetch(server: OpenCodeServer) {
        prefetch(server.endpoint("/") ?: return)
    }

    suspend fun prefetch(url: HttpUrl) {
        if (!url.isHttps) return
        val records = try {
            dependency(DaneTlsaClient).resolve(url.host, url.port)
        } catch (_: CancellationException) {
            throw
        } catch (_: Exception) {
            emptyList()
        }
        store.put(url.host, url.port, records)
    }

    fun clear() {
        store.clear()
        hosts.clear()
    }

    private fun defaultTrustManager(): X509TrustManager {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        return factory.trustManagers.filterIsInstance<X509TrustManager>().first()
    }
}
