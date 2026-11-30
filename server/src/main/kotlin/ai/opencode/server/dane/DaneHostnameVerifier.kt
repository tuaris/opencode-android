package ai.opencode.server.dane

import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSession
import javax.net.ssl.HostnameVerifier

/**
 * Skips hostname verification only for a matched DANE-EE record. DANE-TA and PKIX fallback keep
 * the platform hostname check.
 */
class DaneHostnameVerifier(
    private val store: DaneTlsaStore,
    private val recordsFor: (host: String, port: Int) -> List<DaneTlsaRecord> =
        { host, port -> store.records(host, port) },
) : HostnameVerifier {
    private val delegate: javax.net.ssl.HostnameVerifier = HttpsURLConnection.getDefaultHostnameVerifier()

    override fun verify(hostname: String, session: SSLSession): Boolean {
        val port = session.peerPort.takeIf { it > 0 } ?: return delegate.verify(hostname, session)
        val records = DaneTlsaSet.usable(recordsFor(hostname, port))
            .filter { it.usage == DaneUsage.DANE_EE }
        if (records.isNotEmpty()) {
            val certificates = try {
                session.peerCertificates?.filterIsInstance<X509Certificate>() ?: emptyList()
            } catch (_: SSLException) {
                emptyList()
            }
            val leaf = certificates.firstOrNull()
            if (leaf != null && records.any { DaneVerifier.matches(it, leaf) }) return true
        }
        return delegate.verify(hostname, session)
    }
}
