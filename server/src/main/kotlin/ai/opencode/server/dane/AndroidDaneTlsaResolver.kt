package ai.opencode.server.dane

import android.content.Context
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.os.CancellationSignal
import java.net.IDN
import java.util.concurrent.Executors
import kotlin.coroutines.resume
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

/**
 * Live TLSA resolver through Android's system resolver. Android exposes raw DNS queries with
 * `DnsResolver.rawQuery`, so private DNS and the platform resolver cache are preserved.
 */
internal class AndroidDaneTlsaResolver(private val context: Context) : DaneTlsaClient {
    private val callbackExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "opencode-dane-dns").apply { isDaemon = true }
    }

    override suspend fun resolve(host: String, port: Int): DaneLookupResult = withContext(Dispatchers.IO) {
        if (isIPLiteral(host)) return@withContext DaneLookupResult.NoRecords(DaneLookupResult.DEFAULT_ABSENT_TTL_SECONDS)
        val network = connectivityManager().activeNetwork ?: return@withContext DaneLookupResult.Error
        val name = try {
            DaneDnsMessage.queryName(IDN.toASCII(host), port)
        } catch (_: Exception) {
            return@withContext DaneLookupResult.Error
        }
        val id = (0..0xFFFF).random()
        val query = try {
            DaneDnsMessage.buildQuery(name, DaneDnsMessage.TYPE_TLSA, id)
        } catch (_: Exception) {
            return@withContext DaneLookupResult.Error
        }
        suspendCancellableCoroutine<DaneLookupResult> { continuation ->
            val cancellation = CancellationSignal()
            continuation.invokeOnCancellation { cancellation.cancel() }
            try {
                DnsResolver.getInstance().rawQuery(
                    network,
                    query,
                    DnsResolver.FLAG_EMPTY,
                    callbackExecutor,
                    cancellation,
                    object : DnsResolver.Callback<ByteArray> {
                        override fun onAnswer(answer: ByteArray, rcode: Int) {
                            if (!continuation.isActive) return
                            val result = try {
                                result(answer, rcode, id, name)
                            } catch (_: Exception) {
                                DaneLookupResult.Error
                            }
                            continuation.resume(result)
                        }

                        override fun onError(error: DnsResolver.DnsException) {
                            if (continuation.isActive) continuation.resume(DaneLookupResult.Error)
                        }
                    },
                )
            } catch (_: Exception) {
                if (continuation.isActive) continuation.resume(DaneLookupResult.Error)
            }
        }
    }

    private fun connectivityManager(): ConnectivityManager =
        context.getSystemService(ConnectivityManager::class.java)

    private fun result(answer: ByteArray, rcode: Int, id: Int, name: String): DaneLookupResult {
        if (rcode == RCODE_NXDOMAIN) {
            return DaneLookupResult.NoRecords(DaneLookupResult.DEFAULT_ABSENT_TTL_SECONDS)
        }
        if (rcode != RCODE_NOERROR) return DaneLookupResult.Error
        val records = DaneDnsMessage.parseAnswers(answer, id, name) ?: return DaneLookupResult.Error
        val tlsa = records.mapNotNull { DaneTlsaParser.parseRdata(it.rdata) }
        if (tlsa.isEmpty()) {
            return DaneLookupResult.NoRecords(DaneLookupResult.DEFAULT_ABSENT_TTL_SECONDS)
        }
        val ttl = records.minOfOrNull { it.ttl } ?: DaneLookupResult.DEFAULT_TTL_SECONDS
        return DaneLookupResult.Records(tlsa, clampTtl(ttl))
    }

    private fun clampTtl(ttl: Long): Long = ttl.coerceIn(MIN_TTL_SECONDS, MAX_TTL_SECONDS)

    private fun isIPLiteral(host: String): Boolean {
        if (host.isEmpty()) return false
        if (host.contains(':')) return true
        return host.all { it.isDigit() || it == '.' } && host.count { it == '.' } == 3
    }

    private companion object {
        const val RCODE_NOERROR = 0
        const val RCODE_NXDOMAIN = 3
        const val MIN_TTL_SECONDS = 60L
        const val MAX_TTL_SECONDS = 86_400L
    }
}
