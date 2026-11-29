package ai.opencode.server.dane

import ai.opencode.core.testing.TestIsolationRule
import org.junit.Assert.assertEquals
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
        assertEquals(1, records?.size)
        assertEquals(DaneDnsMessage.TYPE_TLSA, records?.first()?.type)
        assertTrue(rdata.contentEquals(records?.first()?.rdata))
    }

    @Test
    fun rejectsAMismatchedID() {
        val name = "_443._tcp.example.test"
        val query = DaneDnsMessage.buildQuery(name, DaneDnsMessage.TYPE_TLSA, 0x1234)
        val response = response(query, 0x1234, byteArrayOf(3, 1, 1) + ByteArray(32))
        assertNull(DaneDnsMessage.parseAnswers(response, 0x4321, name))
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
        out.addAll(u32(0).toList())
        out.addAll(u16(rdata.size).toList())
        out.addAll(rdata.toList())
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
