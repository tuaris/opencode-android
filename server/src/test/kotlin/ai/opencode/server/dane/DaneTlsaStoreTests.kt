package ai.opencode.server.dane

import ai.opencode.core.testing.TestIsolationRule
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class DaneTlsaStoreTests {
    @get:Rule val isolation = TestIsolationRule()

    @Test
    fun cachesRecordsAndNegativeAnswers() = runBlocking {
        val store = InMemoryDaneTlsaStore()
        val record = DaneTlsaRecord(
            DaneUsage.DANE_EE,
            DaneSelector.CERT,
            DaneMatchingType.FULL,
            byteArrayOf(1),
        )
        var lookups = 0
        val first = store.recordsOrLookup("opencode.test", 443) {
            lookups += 1
            DaneLookupResult.Records(listOf(record), 60)
        }
        val second = store.recordsOrLookup("opencode.test", 443) {
            lookups += 1
            DaneLookupResult.Error
        }
        assertEquals(1, first.size)
        assertEquals(1, second.size)
        assertEquals(1, lookups)

        var negativeLookups = 0
        store.recordsOrLookup("example.test", 443) {
            negativeLookups += 1
            DaneLookupResult.NoRecords(60)
        }
        val absent = store.recordsOrLookup("example.test", 443) {
            negativeLookups += 1
            DaneLookupResult.Error
        }
        assertTrue(absent.isEmpty())
        assertEquals(1, negativeLookups)
    }

    @Test
    fun errorsDoNotReplaceGoodRecords() = runBlocking {
        val store = InMemoryDaneTlsaStore()
        val record = DaneTlsaRecord(
            DaneUsage.DANE_TA,
            DaneSelector.CERT,
            DaneMatchingType.FULL,
            byteArrayOf(2),
        )
        store.recordsOrLookup("opencode.test", 443) { DaneLookupResult.Records(listOf(record), 60) }
        val afterError = store.recordsOrLookup("opencode.test", 443) { DaneLookupResult.Error }
        assertEquals(1, afterError.size)
    }
}
