package ai.opencode.server.dane

import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.Date

/** DANE-TA and DANE-EE checks over a presented certificate chain. */
object DaneVerifier {
    class DaneVerificationException(message: String, cause: Throwable? = null) : Exception(message, cause)

    /**
     * Returns true when [records] authenticate [chain]. The caller has already applied the
     * usability and digest-agility filter and checked that at least one record is usable.
     */
    fun verifies(chain: Array<X509Certificate>, records: List<DaneTlsaRecord>): Boolean {
        if (chain.isEmpty() || records.isEmpty()) return false
        if (verifyDaneEE(chain, records)) return true
        return verifyDaneTA(chain, records)
    }

    private fun verifyDaneEE(chain: Array<X509Certificate>, records: List<DaneTlsaRecord>): Boolean {
        val leaf = chain[0]
        return records.any { record ->
            record.usage == DaneUsage.DANE_EE && matches(record, leaf)
        }
    }

    private fun verifyDaneTA(chain: Array<X509Certificate>, records: List<DaneTlsaRecord>): Boolean {
        for (record in records) {
            if (record.usage != DaneUsage.DANE_TA) continue
            val anchor = anchorFor(record, chain) ?: continue
            if (validates(chain, anchor)) return true
        }
        return false
    }

    fun matches(record: DaneTlsaRecord, certificate: X509Certificate): Boolean {
        if (!record.isUsable) return false
        val actual = when (record.selector) {
            DaneSelector.CERT -> certificate.encoded
            DaneSelector.SPKI -> certificate.publicKey.encoded
            DaneSelector.UNKNOWN -> return false
        }
        return when (record.matchingType) {
            DaneMatchingType.FULL -> actual.contentEquals(record.data)
            DaneMatchingType.SHA256 -> digest("SHA-256", actual).contentEquals(record.data)
            DaneMatchingType.SHA512 -> digest("SHA-512", actual).contentEquals(record.data)
            DaneMatchingType.UNKNOWN -> false
        }
    }

    private fun anchorFor(record: DaneTlsaRecord, chain: Array<X509Certificate>): X509Certificate? {
        if (record.usage != DaneUsage.DANE_TA || !record.isUsable) return null
        return when (record.selector) {
            DaneSelector.CERT -> when (record.matchingType) {
                DaneMatchingType.FULL -> parseCertificate(record.data) ?: chain.firstOrNull { it.encoded.contentEquals(record.data) }
                DaneMatchingType.SHA256, DaneMatchingType.SHA512 -> chain.firstOrNull { matches(record, it) }
                DaneMatchingType.UNKNOWN -> null
            }
            DaneSelector.SPKI -> chain.firstOrNull { matches(record, it) }
            DaneSelector.UNKNOWN -> null
        }
    }

    private fun validates(chain: Array<X509Certificate>, anchor: X509Certificate): Boolean {
        return try {
            val parameters = PKIXParameters(setOf(TrustAnchor(anchor, null))).apply {
                isRevocationEnabled = false
                date = Date()
            }
            val path = CertificateFactory.getInstance("X.509")
                .generateCertPath(trimToAnchor(chain, anchor))
            java.security.cert.CertPathValidator.getInstance("PKIX").validate(path, parameters)
            true
        } catch (error: Exception) {
            false
        }
    }

    private fun trimToAnchor(chain: Array<X509Certificate>, anchor: X509Certificate): List<X509Certificate> {
        val anchorIndex = chain.indexOfFirst { it == anchor }
        if (anchorIndex < 0) return chain.toList()
        return chain.toList().subList(0, anchorIndex)
    }

    private fun parseCertificate(data: ByteArray): X509Certificate? = try {
        CertificateFactory.getInstance("X.509")
            .generateCertificate(data.inputStream()) as? X509Certificate
    } catch (_: Exception) {
        null
    }

    private fun digest(algorithm: String, data: ByteArray): ByteArray =
        MessageDigest.getInstance(algorithm).digest(data)
}
