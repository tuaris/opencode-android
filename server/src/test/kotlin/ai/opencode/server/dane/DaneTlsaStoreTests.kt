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
        val record = record(1)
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
    fun expiredLookupErrorsServeThePreviousRecords() = runBlocking {
        var now = 0L
        val store = InMemoryDaneTlsaStore { now }
        val record = record(2)
        var lookups = 0

        store.recordsOrLookup("opencode.test", 443) {
            lookups += 1
            DaneLookupResult.Records(listOf(record), 1)
        }
        assertEquals(1, lookups)

        now += 2_000L
        val afterExpiry = store.recordsOrLookup("opencode.test", 443) {
            lookups += 1
            DaneLookupResult.Error
        }
        assertEquals(2, lookups)
        assertEquals(1, afterExpiry.size)

        now += 5_000L
        val duringRetry = store.recordsOrLookup("opencode.test", 443) {
            lookups += 1
            DaneLookupResult.Error
        }
        assertEquals(2, lookups)
        assertEquals(1, duringRetry.size)
    }

    @Test
    fun lookupFailuresHaveTheirOwnShortRetryWindow() = runBlocking {
        var now = 0L
        val store = InMemoryDaneTlsaStore { now }
        var lookups = 0
        val failing = suspend {
            lookups += 1
            DaneLookupResult.Error
        }

        assertTrue(store.recordsOrLookup("opencode.test", 443, failing).isEmpty())
        assertEquals(1, lookups)

        now += 5_000L
        assertTrue(store.recordsOrLookup("opencode.test", 443, failing).isEmpty())
        assertEquals(1, lookups)

        now += 15_000L
        assertTrue(store.recordsOrLookup("opencode.test", 443, failing).isEmpty())
        assertEquals(2, lookups)
    }

    private fun record(value: Int) = DaneTlsaRecord(
        DaneUsage.DANE_TA,
        DaneSelector.CERT,
        DaneMatchingType.FULL,
        byteArrayOf(value.toByte()),
    )
}
