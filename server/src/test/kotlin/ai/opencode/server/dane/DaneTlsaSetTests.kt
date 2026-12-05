package ai.opencode.server.dane

import ai.opencode.core.testing.TestIsolationRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class DaneTlsaSetTests {
    @get:Rule val isolation = TestIsolationRule()

    @Test
    fun dropsUnusableRecordsAndKeepsTheStrongestHash() {
        val sha256 = ByteArray(32) { 0x11 }
        val sha512 = ByteArray(64) { 0x22 }
        val full = byteArrayOf(1)
        val records = listOf(
            DaneTlsaRecord(DaneUsage.DANE_EE, DaneSelector.CERT, DaneMatchingType.SHA256, sha256),
            DaneTlsaRecord(DaneUsage.DANE_EE, DaneSelector.CERT, DaneMatchingType.FULL, full),
            DaneTlsaRecord(DaneUsage.DANE_EE, DaneSelector.CERT, DaneMatchingType.SHA512, sha512),
            DaneTlsaRecord(DaneUsage.PKIX_TA, DaneSelector.CERT, DaneMatchingType.FULL, full),
        )
        val usable = DaneTlsaSet.usable(records)
        assertEquals(2, usable.size)
        assertTrue(usable[0].matchingType == DaneMatchingType.FULL)
        assertTrue(usable[1].matchingType == DaneMatchingType.SHA512)
    }
}
