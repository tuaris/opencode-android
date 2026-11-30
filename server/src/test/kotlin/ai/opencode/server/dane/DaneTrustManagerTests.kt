package ai.opencode.server.dane

import ai.opencode.core.testing.TestIsolationRule
import java.lang.reflect.Proxy
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLSession
import javax.net.ssl.X509ExtendedTrustManager
import org.junit.Assert.assertEquals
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

    @Test
    fun theHandshakeRecordSupplierReplacesACachedRead() {
        val record = DaneTlsaRecord(
            DaneUsage.DANE_EE,
            DaneSelector.CERT,
            DaneMatchingType.FULL,
            certificate.encoded,
        )
        var requested: Pair<String, Int>? = null
        val trustManager = DaneTrustManager(FakeDelegate(), InMemoryDaneTlsaStore()) { host, port ->
            requested = host to port
            listOf(record)
        }
        assertTrue(trustManager.daneDecision(arrayOf(certificate), "opencode.test", 443) == true)
        assertEquals("opencode.test" to 443, requested)
    }

    @Test
    fun aMatchedDaneEeRecordSkipsHostnameVerification() {
        val store = InMemoryDaneTlsaStore()
        store.put(
            "opencode.test",
            443,
            listOf(
                DaneTlsaRecord(
                    DaneUsage.DANE_EE,
                    DaneSelector.CERT,
                    DaneMatchingType.FULL,
                    certificate.encoded,
                ),
            ),
            60,
        )
        val verifier = DaneHostnameVerifier(store)
        val session = fakeSession("wrong.test", 443, certificate)
        assertTrue(verifier.verify("opencode.test", session))
    }

    @Test
    fun aDaneTaMatchKeepsHostnameVerification() {
        val store = InMemoryDaneTlsaStore()
        store.put(
            "opencode.test",
            443,
            listOf(
                DaneTlsaRecord(
                    DaneUsage.DANE_TA,
                    DaneSelector.CERT,
                    DaneMatchingType.FULL,
                    certificate.encoded,
                ),
            ),
            60,
        )
        val verifier = DaneHostnameVerifier(store)
        val session = fakeSession("wrong.test", 443, certificate)
        assertFalse(verifier.verify("opencode.test", session))
    }

    @Test
    fun anUnmatchedDaneEeRecordKeepsHostnameVerification() {
        val store = InMemoryDaneTlsaStore()
        store.put(
            "opencode.test",
            443,
            listOf(
                DaneTlsaRecord(
                    DaneUsage.DANE_EE,
                    DaneSelector.SPKI,
                    DaneMatchingType.SHA256,
                    ByteArray(32),
                ),
            ),
            60,
        )
        val verifier = DaneHostnameVerifier(store)
        val session = fakeSession("wrong.test", 443, certificate)
        assertFalse(verifier.verify("opencode.test", session))
    }

    private fun fakeSession(host: String, port: Int, certificate: X509Certificate): SSLSession =
        Proxy.newProxyInstance(
            SSLSession::class.java.classLoader,
            arrayOf(SSLSession::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getPeerHost" -> host
                "getPeerPort" -> port
                "getPeerCertificates" -> arrayOf<Certificate>(certificate)
                "equals" -> false
                "hashCode" -> System.identityHashCode(this)
                "toString" -> "FakeSSLSession"
                else -> throw UnsupportedOperationException(method.name)
            }
        } as SSLSession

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
