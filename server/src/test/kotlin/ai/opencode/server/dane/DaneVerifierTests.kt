package ai.opencode.server.dane

import ai.opencode.core.testing.TestIsolationRule
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class DaneVerifierTests {
    @get:Rule val isolation = TestIsolationRule()

    private val certificate: X509Certificate by lazy {
        val stream = requireNotNull(javaClass.classLoader?.getResourceAsStream("dane/test-leaf.pem"))
        stream.use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
    }

    @Test
    fun daneEeMatchesTheLeafCertificate() {
        val record = DaneTlsaRecord(
            DaneUsage.DANE_EE,
            DaneSelector.CERT,
            DaneMatchingType.FULL,
            certificate.encoded,
        )
        assertTrue(DaneVerifier.verifies(arrayOf(certificate), listOf(record)))
    }

    @Test
    fun daneEeMatchesTheLeafPublicKeyDigest() {
        val spki = certificate.publicKey.encoded
        val record = DaneTlsaRecord(
            DaneUsage.DANE_EE,
            DaneSelector.SPKI,
            DaneMatchingType.SHA256,
            MessageDigest.getInstance("SHA-256").digest(spki),
        )
        assertTrue(DaneVerifier.verifies(arrayOf(certificate), listOf(record)))
    }

    @Test
    fun daneTaAcceptsASelfSignedAnchor() {
        val record = DaneTlsaRecord(
            DaneUsage.DANE_TA,
            DaneSelector.CERT,
            DaneMatchingType.FULL,
            certificate.encoded,
        )
        assertTrue(DaneVerifier.verifies(arrayOf(certificate), listOf(record)))
    }

    @Test
    fun aNonMatchingRecordFails() {
        val record = DaneTlsaRecord(
            DaneUsage.DANE_EE,
            DaneSelector.SPKI,
            DaneMatchingType.SHA256,
            ByteArray(32),
        )
        assertFalse(DaneVerifier.verifies(arrayOf(certificate), listOf(record)))
    }
}
