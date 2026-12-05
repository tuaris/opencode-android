package ai.opencode.server.dane

import ai.opencode.core.log.AppLog
import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

/**
 * DANE-first server trust manager. Usable TLSA records are authoritative: a match accepts, no
 * match rejects. With no usable records, verification falls back to [delegate].
 */
class DaneTrustManager(
    private val delegate: X509TrustManager,
    private val store: DaneTlsaStore,
    private val recordsFor: (host: String, port: Int) -> List<DaneTlsaRecord> =
        { host, port -> store.records(host, port) },
) : X509ExtendedTrustManager() {
    override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers

    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
        delegate.checkClientTrusted(chain, authType)
    }

    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String, socket: Socket) {
        val extended = delegate as? X509ExtendedTrustManager
        if (extended != null) {
            extended.checkClientTrusted(chain, authType, socket)
        } else {
            delegate.checkClientTrusted(chain, authType)
        }
    }

    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String, engine: SSLEngine) {
        val extended = delegate as? X509ExtendedTrustManager
        if (extended != null) {
            extended.checkClientTrusted(chain, authType, engine)
        } else {
            delegate.checkClientTrusted(chain, authType)
        }
    }

    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
        delegate.checkServerTrusted(chain, authType)
    }

    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String, socket: Socket) {
        val peer = peerFor(socket)
        if (peer != null) {
            when (val dane = daneDecision(chain, peer.first, peer.second)) {
                false -> throw CertificateException("DANE TLSA verification failed")
                true -> return
                null -> Unit
            }
        }
        val extended = delegate as? X509ExtendedTrustManager
        if (extended != null) {
            extended.checkServerTrusted(chain, authType, socket)
        } else {
            delegate.checkServerTrusted(chain, authType)
        }
    }

    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String, engine: SSLEngine) {
        val peer = peerFor(engine)
        if (peer != null) {
            when (val dane = daneDecision(chain, peer.first, peer.second)) {
                false -> throw CertificateException("DANE TLSA verification failed")
                true -> return
                null -> Unit
            }
        }
        val extended = delegate as? X509ExtendedTrustManager
        if (extended != null) {
            extended.checkServerTrusted(chain, authType, engine)
        } else {
            delegate.checkServerTrusted(chain, authType)
        }
    }

    internal fun daneDecision(chain: Array<X509Certificate>, host: String, port: Int): Boolean? {
        val records = DaneTlsaSet.usable(recordsFor(host, port))
        val decision = if (records.isEmpty()) {
            null
        } else {
            DaneVerifier.verifies(chain, records)
        }
        AppLog.network.debug {
            "DANE TLSA decision: records=${records.size}, certificates=${chain.size}, decision=${decision ?: "fallback"}"
        }
        return decision
    }

    private fun peerFor(socket: Socket): Pair<String, Int>? {
        if (socket !is SSLSocket) return null
        val session = socket.handshakeSession ?: return null
        val host = session.peerHost ?: return null
        val port = session.peerPort.takeIf { it > 0 } ?: socket.port
        return normalizeHost(host) to port
    }

    private fun peerFor(engine: SSLEngine): Pair<String, Int>? {
        val host = engine.peerHost ?: return null
        return normalizeHost(host) to engine.peerPort
    }

    private fun normalizeHost(host: String): String = host.trim('[', ']').trimEnd('.')
}
