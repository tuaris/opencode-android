package ai.opencode.server.dane

import ai.opencode.core.testing.TestIsolationRule
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.X509ExtendedTrustManager
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class DaneTrustManagerTests {
    @get:Rule val isolation = TestIsolationRule()

    private val certificate: X509Certificate by lazy {
        val stream = requireNotNull(javaClass.classLoader?.getResourceAsStream("dane/test-leaf.pem"))
        stream.use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
    }

    @Test
    fun noUsableRecordsFallsBackToThePlatformTrustManager() {
        val store = InMemoryDaneTlsaStore()
        val trustManager = DaneTrustManager(FakeDelegate(), store)
        assertNull(trustManager.daneDecision(arrayOf(certificate), "opencode.test", 443))
    }

    @Test
    fun aMatchingDaneRecordIsAuthoritative() {
        val store = InMemoryDaneTlsaStore()
        val record = DaneTlsaRecord(
            DaneUsage.DANE_EE,
            DaneSelector.CERT,
            DaneMatchingType.FULL,
            certificate.encoded,
        )
        store.put("opencode.test", 443, listOf(record), 60)
        val trustManager = DaneTrustManager(FakeDelegate(), store)
        assertTrue(trustManager.daneDecision(arrayOf(certificate), "opencode.test", 443) == true)
    }

    @Test
    fun aNonMatchingDaneRecordFails() {
        val store = InMemoryDaneTlsaStore()
        val record = DaneTlsaRecord(
            DaneUsage.DANE_EE,
            DaneSelector.SPKI,
            DaneMatchingType.SHA256,
            ByteArray(32),
        )
        store.put("opencode.test", 443, listOf(record), 60)
        val trustManager = DaneTrustManager(FakeDelegate(), store)
        assertFalse(trustManager.daneDecision(arrayOf(certificate), "opencode.test", 443) == true)
    }

    private class FakeDelegate : X509ExtendedTrustManager() {
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = Unit
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String, socket: java.net.Socket) = Unit
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String, engine: javax.net.ssl.SSLEngine) = Unit
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) = Unit
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String, socket: java.net.Socket) = Unit
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String, engine: javax.net.ssl.SSLEngine) = Unit
    }
}
