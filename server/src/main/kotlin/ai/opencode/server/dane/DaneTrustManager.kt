package ai.opencode.server.dane

import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * DANE-first server trust manager. When usable TLSA records exist for the peer, the chain must
 * match one; otherwise verification falls back to [delegate].
 */
class DaneTrustManager(
    private val delegate: X509TrustManager,
    private val store: DaneTlsaStore,
    private val hosts: DaneHostMap,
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
        if (peer != null && !verify(chain, peer.first, peer.second)) {
            throw CertificateException("DANE TLSA verification failed")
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
        if (peer != null && !verify(chain, peer.first, peer.second)) {
            throw CertificateException("DANE TLSA verification failed")
        }
        val extended = delegate as? X509ExtendedTrustManager
        if (extended != null) {
            extended.checkServerTrusted(chain, authType, engine)
        } else {
            delegate.checkServerTrusted(chain, authType)
        }
    }

    /** False only when usable TLSA records exist and none matches the chain. */
    private fun verify(chain: Array<X509Certificate>, host: String, port: Int): Boolean {
        val records = DaneTlsaSet.usable(store.records(host, port))
        if (records.isEmpty()) return true
        return DaneVerifier.verifies(chain, records)
    }

    private fun peerFor(socket: Socket): Pair<String, Int>? {
        val port = if (socket is SSLSocket) {
            socket.handshakeSession?.peerPort?.takeIf { it > 0 } ?: socket.port
        } else {
            socket.port
        }
        if (socket is SSLSocket) {
            socket.handshakeSession?.peerHost?.let { return normalizeHost(it) to port }
        }
        val address = socket.inetAddress ?: return null
        return hosts.hostFor(address)?.let { it to port }
    }

    private fun peerFor(engine: SSLEngine): Pair<String, Int>? {
        val host = engine.peerHost ?: return null
        return normalizeHost(host) to engine.peerPort
    }

    private fun normalizeHost(host: String): String = host.trim('[', ']').trimEnd('.')
}
