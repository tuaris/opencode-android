package ai.opencode.server.dane

import ai.opencode.core.testing.TestIsolationRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class DaneDnsMessageTests {
    @get:Rule val isolation = TestIsolationRule()

    @Test
    fun buildsTheTlsaQueryName() {
        assertEquals("_443._tcp.example.test", DaneDnsMessage.queryName("Example.test.", 443))
    }

    @Test
    fun parsesTlsaAnswers() {
        val name = "_443._tcp.example.test"
        val query = DaneDnsMessage.buildQuery(name, DaneDnsMessage.TYPE_TLSA, 0x1234)
        val rdata = byteArrayOf(3, 1, 1) + ByteArray(32) { 0x5A }
        val response = response(query, 0x1234, rdata)
        val records = DaneDnsMessage.parseAnswers(response, 0x1234, name)
        assertNotNull(records)
        assertEquals(1, records!!.size)
        assertEquals(DaneDnsMessage.TYPE_TLSA, records.first().type)
        assertEquals(60L, records.first().ttl)
        assertTrue(rdata.contentEquals(records.first().rdata))
    }

    @Test
    fun rejectsAMismatchedID() {
        val name = "_443._tcp.example.test"
        val query = DaneDnsMessage.buildQuery(name, DaneDnsMessage.TYPE_TLSA, 0x1234)
        val response = response(query, 0x1234, byteArrayOf(3, 1, 1) + ByteArray(32))
        assertNull(DaneDnsMessage.parseAnswers(response, 0x4321, name))
    }

    @Test
    fun rejectsTruncatedAnswers() {
        val name = "_443._tcp.example.test"
        val query = DaneDnsMessage.buildQuery(name, DaneDnsMessage.TYPE_TLSA, 0x1234)
        val response = response(query, 0x1234, byteArrayOf(3, 1, 1) + ByteArray(32))
        for (size in 12 until response.size) {
            assertNull(DaneDnsMessage.parseAnswers(response.copyOf(size), 0x1234, name))
        }
    }

    @Test
    fun followsTheCnameChainFromTheQueriedName() {
        val queried = "_443._tcp.example.test"
        val alias = "_443._tcp.alias.test"
        val target = "_443._tcp.target.test"
        val records = DaneDnsMessage.parseAnswers(
            tlsaMessage(
                queried,
                0x1234,
                record(queried, 5, 60, nameBytes(alias)),
                record(alias, 5, 60, nameBytes(target)),
                record(target, DaneDnsMessage.TYPE_TLSA, 60, byteArrayOf(3, 1, 1) + ByteArray(32)),
            ),
            0x1234,
            queried,
        )
        assertNotNull(records)
        assertEquals(1, records!!.size)
        assertEquals(target, records.first().name)
    }

    @Test
    fun ignoresRecordsUnderAnUnrelatedOwner() {
        val queried = "_443._tcp.example.test"
        val records = DaneDnsMessage.parseAnswers(
            tlsaMessage(
                queried,
                0x1234,
                record(queried, 5, 60, nameBytes("_443._tcp.alias.test")),
                record("_443._tcp.unrelated.test", DaneDnsMessage.TYPE_TLSA, 60, byteArrayOf(3, 1, 1) + ByteArray(32)),
            ),
            0x1234,
            queried,
        )
        assertNotNull(records)
        assertTrue(records!!.isEmpty())
    }

    @Test
    fun terminatesACnameOwnerCycle() {
        val queried = "_443._tcp.example.test"
        val loop = "_443._tcp.loop.test"
        val records = DaneDnsMessage.parseAnswers(
            tlsaMessage(
                queried,
                0x1234,
                record(queried, 5, 60, nameBytes(loop)),
                record(loop, 5, 60, nameBytes(queried)),
                record(loop, DaneDnsMessage.TYPE_TLSA, 60, byteArrayOf(3, 1, 1) + ByteArray(32)),
            ),
            0x1234,
            queried,
        )
        assertNotNull(records)
        assertEquals(1, records!!.size)
        assertEquals(loop, records.first().name)
    }

    @Test
    fun parsesAValidEmptyAnswer() {
        val name = "_443._tcp.example.test"
        val records = DaneDnsMessage.parseAnswers(tlsaMessage(name, 0x1234), 0x1234, name)
        assertNotNull(records)
        assertTrue(records!!.isEmpty())
    }

    private fun response(query: ByteArray, id: Int, rdata: ByteArray): ByteArray {
        var nameEnd = 12
        while (query[nameEnd].toInt() != 0) {
            nameEnd += 1 + (query[nameEnd].toInt() and 0xFF)
        }
        val question = query.copyOfRange(12, nameEnd + 5)
        val answerName = query.copyOfRange(12, nameEnd + 1)
        val out = ArrayList<Byte>()
        out.addAll(
            byteArrayOf(
                ((id shr 8) and 0xFF).toByte(),
                (id and 0xFF).toByte(),
                0x81.toByte(),
                0x80.toByte(),
                0, 1, 0, 1, 0, 0, 0, 0,
            ).toList(),
        )
        out.addAll(question.toList())
        out.addAll(answerName.toList())
        out.addAll(u16(DaneDnsMessage.TYPE_TLSA).toList())
        out.addAll(u16(1).toList())
        out.addAll(u32(60).toList())
        out.addAll(u16(rdata.size).toList())
        out.addAll(rdata.toList())
        return out.toByteArray()
    }

    private fun tlsaMessage(name: String, id: Int, vararg answers: ByteArray): ByteArray {
        val query = DaneDnsMessage.buildQuery(name, DaneDnsMessage.TYPE_TLSA, id)
        val out = ArrayList<Byte>(query.size + answers.sumOf { it.size })
        out.addAll(
            byteArrayOf(
                ((id shr 8) and 0xFF).toByte(),
                (id and 0xFF).toByte(),
                0x81.toByte(),
                0x80.toByte(),
                0, 1,
                0, answers.size.toByte(),
                0, 0,
                0, 0,
            ).toList(),
        )
        out.addAll(query.copyOfRange(12, query.size).toList())
        answers.forEach { out.addAll(it.toList()) }
        return out.toByteArray()
    }

    private fun record(owner: String, type: Int, ttl: Int, rdata: ByteArray): ByteArray {
        val ownerBytes = nameBytes(owner)
        val out = ArrayList<Byte>(ownerBytes.size + 10 + rdata.size)
        out.addAll(ownerBytes.toList())
        out.addAll(u16(type).toList())
        out.addAll(u16(1).toList())
        out.addAll(u32(ttl).toList())
        out.addAll(u16(rdata.size).toList())
        out.addAll(rdata.toList())
        return out.toByteArray()
    }

    private fun nameBytes(name: String): ByteArray {
        val out = ArrayList<Byte>()
        for (label in name.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.add(bytes.size.toByte())
            out.addAll(bytes.toList())
        }
        out.add(0)
        return out.toByteArray()
    }

    private fun u16(value: Int): ByteArray = byteArrayOf(
        ((value shr 8) and 0xFF).toByte(),
        (value and 0xFF).toByte(),
    )

    private fun u32(value: Int): ByteArray = byteArrayOf(
        ((value shr 24) and 0xFF).toByte(),
        ((value shr 16) and 0xFF).toByte(),
        ((value shr 8) and 0xFF).toByte(),
        (value and 0xFF).toByte(),
    )
}
