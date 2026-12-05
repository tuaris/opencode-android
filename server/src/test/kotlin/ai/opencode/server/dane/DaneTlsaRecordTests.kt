package ai.opencode.server.dane

import ai.opencode.core.testing.TestIsolationRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class DaneTlsaRecordTests {
    @get:Rule val isolation = TestIsolationRule()

    @Test
    fun parsesUsableDaneRecords() {
        val record = DaneTlsaParser.parseRdata(byteArrayOf(3, 1, 1) + ByteArray(32) { 0x2A })
        assertEquals(DaneUsage.DANE_EE, record?.usage)
        assertEquals(DaneSelector.SPKI, record?.selector)
        assertEquals(DaneMatchingType.SHA256, record?.matchingType)
        assertTrue(record?.isUsable == true)
    }

    @Test
    fun rejectsTruncatedAndUnusableRecords() {
        assertEquals(null, DaneTlsaParser.parseRdata(byteArrayOf(3, 1)))
        val pkix = DaneTlsaParser.parseRdata(byteArrayOf(1, 0, 0, 1))
        assertFalse(pkix?.isUsable == true)
        val shortDigest = DaneTlsaParser.parseRdata(byteArrayOf(3, 1, 1, 1))
        assertFalse(shortDigest?.isUsable == true)
    }
}
