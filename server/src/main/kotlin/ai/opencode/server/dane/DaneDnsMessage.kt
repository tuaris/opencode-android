package ai.opencode.server.dane

import kotlin.random.Random

/** Minimal DNS wire codec for TLSA lookups: one question and answer-section TLSA records. */
object DaneDnsMessage {
    const val TYPE_TLSA = 52
    private const val TYPE_CNAME = 5
    private const val CLASS_IN = 1
    private const val MAX_CNAME_CHAIN = 16

    data class ResourceRecord(
        val name: String,
        val type: Int,
        val klass: Int,
        val ttl: Long,
        val rdata: ByteArray,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is ResourceRecord) return false
            return name == other.name &&
                type == other.type &&
                klass == other.klass &&
                ttl == other.ttl &&
                rdata.contentEquals(other.rdata)
        }

        override fun hashCode(): Int {
            var result = name.hashCode()
            result = 31 * result + type
            result = 31 * result + klass
            result = 31 * result + ttl.hashCode()
            result = 31 * result + rdata.contentHashCode()
            return result
        }
    }

    fun queryName(host: String, port: Int): String = "_$port._tcp.${normalizeName(host)}"

    fun buildQuery(name: String, type: Int = TYPE_TLSA, id: Int = Random.nextInt(0, 0x10000)): ByteArray {
        val labels = encodeName(name)
        val out = ArrayList<Byte>(12 + labels.size + 4)
        out.addAll(u16(id).toList())
        out.addAll(u16(0x0100).toList())
        out.addAll(u16(1).toList())
        out.addAll(u16(0).toList())
        out.addAll(u16(0).toList())
        out.addAll(u16(0).toList())
        out.addAll(labels.toList())
        out.addAll(u16(type).toList())
        out.addAll(u16(CLASS_IN).toList())
        return out.toByteArray()
    }

    /**
     * Parses a response for [id] and [name]. A null result means the response is unusable. Records
     * accepted for a CNAME must be under a target reached from the queried name.
     */
    fun parseAnswers(message: ByteArray, id: Int, name: String): List<ResourceRecord>? {
        if (message.size < 12) return null
        val responseID = readU16(message, 0) ?: return null
        if (responseID != id) return null
        val flags = readU16(message, 2) ?: return null
        if ((flags and 0x8000) == 0) return null
        if ((flags and 0x000F) != 0) return null
        if ((flags and 0x0200) != 0) return null

        val questions = readU16(message, 4) ?: return null
        val answers = readU16(message, 6) ?: return null
        var offset = 12
        repeat(questions) {
            val read = readName(message, offset) ?: return null
            offset = read.next + 4
            if (offset > message.size) return null
        }

        val parsed = ArrayList<ParsedRecord>(answers)
        repeat(answers) {
            val record = readAnswer(message, offset) ?: return null
            offset = record.next
            parsed += ParsedRecord(
                name = normalizeName(record.name),
                type = record.type,
                klass = record.klass,
                ttl = record.ttl,
                rdata = record.rdata,
                cnameTarget = record.cnameTarget,
            )
        }

        val expected = normalizeName(name)
        val owners = linkedSetOf(expected)
        var current = expected
        repeat(MAX_CNAME_CHAIN) {
            val target = parsed.firstOrNull {
                it.type == TYPE_CNAME && it.klass == CLASS_IN && it.name == current
            }?.cnameTarget ?: return@repeat
            if (!owners.add(target)) return@repeat
            current = target
        }

        return parsed
            .filter { it.type == TYPE_TLSA && it.klass == CLASS_IN && it.name in owners }
            .map { ResourceRecord(it.name, it.type, it.klass, it.ttl, it.rdata) }
    }

    private data class ParsedRecord(
        val name: String,
        val type: Int,
        val klass: Int,
        val ttl: Long,
        val rdata: ByteArray,
        val cnameTarget: String?,
    )

    private data class AnswerRead(
        val name: String,
        val type: Int,
        val klass: Int,
        val ttl: Long,
        val rdata: ByteArray,
        val cnameTarget: String?,
        val next: Int,
    )

    private fun readAnswer(message: ByteArray, start: Int): AnswerRead? {
        val name = readName(message, start) ?: return null
        var offset = name.next
        if (offset + 10 > message.size) return null
        val type = readU16(message, offset) ?: return null
        val klass = readU16(message, offset + 2) ?: return null
        val ttl = readU32(message, offset + 4) ?: return null
        val length = readU16(message, offset + 8) ?: return null
        offset += 10
        if (offset + length > message.size) return null
        val rdataOffset = offset
        val rdata = message.copyOfRange(offset, offset + length)
        offset += length
        val cnameTarget = if (type == TYPE_CNAME && klass == CLASS_IN) {
            readName(message, rdataOffset)?.name?.let(::normalizeName)
        } else {
            null
        }
        return AnswerRead(name.name, type, klass, ttl, rdata, cnameTarget, offset)
    }

    private fun encodeName(name: String): ByteArray {
        val normalized = normalizeName(name)
        require(normalized.isNotEmpty()) { "invalid DNS name" }
        val labels = normalized.split('.')
        val out = ArrayList<Byte>()
        for (label in labels) {
            require(label.isNotEmpty() && label.length <= 63) { "invalid DNS label" }
            out.add(label.length.toByte())
            for (ch in label) {
                require(ch.code <= 0xFF) { "invalid DNS character" }
                out.add(ch.code.toByte())
            }
        }
        out.add(0)
        return out.toByteArray()
    }

    private fun normalizeName(name: String): String = name.trimEnd('.').lowercase()

    private data class NameRead(val name: String, val next: Int)

    private fun readName(message: ByteArray, start: Int): NameRead? {
        val labels = ArrayList<String>()
        var offset = start
        var jumped = false
        var next = start
        var jumps = 0
        while (true) {
            if (offset >= message.size) return null
            val length = message[offset].toInt() and 0xFF
            when {
                length == 0 -> {
                    offset += 1
                    if (!jumped) next = offset
                    return NameRead(labels.joinToString("."), next)
                }
                (length and 0xC0) == 0xC0 -> {
                    if (offset + 1 >= message.size) return null
                    val pointer = ((length and 0x3F) shl 8) or (message[offset + 1].toInt() and 0xFF)
                    if (!jumped) {
                        next = offset + 2
                        jumped = true
                    }
                    jumps += 1
                    if (jumps > MAX_CNAME_CHAIN || pointer >= message.size) return null
                    offset = pointer
                }
                (length and 0xC0) != 0 -> return null
                else -> {
                    if (offset + 1 + length > message.size) return null
                    val label = String(message, offset + 1, length, Charsets.US_ASCII)
                    labels.add(label)
                    offset += 1 + length
                }
            }
        }
    }

    private fun u16(value: Int): ByteArray = byteArrayOf(
        ((value shr 8) and 0xFF).toByte(),
        (value and 0xFF).toByte(),
    )

    private fun readU16(message: ByteArray, offset: Int): Int? {
        if (offset < 0 || offset + 2 > message.size) return null
        return ((message[offset].toInt() and 0xFF) shl 8) or (message[offset + 1].toInt() and 0xFF)
    }

    private fun readU32(message: ByteArray, offset: Int): Long? {
        if (offset < 0 || offset + 4 > message.size) return null
        return ((message[offset].toLong() and 0xFF) shl 24) or
            ((message[offset + 1].toLong() and 0xFF) shl 16) or
            ((message[offset + 2].toLong() and 0xFF) shl 8) or
            (message[offset + 3].toLong() and 0xFF)
    }
}
