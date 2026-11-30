package ai.opencode.server.dane

import kotlin.random.Random

/** Minimal DNS wire codec for TLSA lookups: one question and answer-section TLSA records. */
object DaneDnsMessage {
    const val TYPE_TLSA = 52
    private const val TYPE_CNAME = 5
    private const val CLASS_IN = 1

    class TruncatedException(message: String) : Exception(message)
    class MalformedException(message: String) : Exception(message)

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
        out.addAll(u16(0x0100).toList()) // recursion desired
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
     * Parses a response for [id] and [name]. Returns only the answer-section records; a null
     * result means the response is unusable for this lookup.
     */
    fun parseAnswers(message: ByteArray, id: Int, name: String): List<ResourceRecord>? {
        if (message.size < 12) return null
        val responseID = readU16(message, 0)
        if (responseID != id) return null
        val flags = readU16(message, 2)
        if ((flags and 0x8000) == 0) return null
        if ((flags and 0x000F) != 0) return null
        if ((flags and 0x0200) != 0) throw TruncatedException("DNS response truncated")
        var offset = 12
        val questions = readU16(message, 4)
        repeat(questions) {
            offset = skipName(message, offset)
            if (offset + 4 > message.size) return null
            offset += 4
        }
        val answers = readU16(message, 6)
        val expected = normalizeName(name)
        val records = ArrayList<ResourceRecord>()
        val cnameTargets = HashSet<String>()
        repeat(answers) {
            val read = readName(message, offset) ?: return null
            offset = read.next
            if (offset + 10 > message.size) return null
            val type = readU16(message, offset)
            val klass = readU16(message, offset + 2)
            val ttl = readU32(message, offset + 4)
            val length = readU16(message, offset + 8)
            offset += 10
            if (offset + length > message.size) return null
            val rdataOffset = offset
            val rdata = message.copyOfRange(offset, offset + length)
            offset += length
            if (type == TYPE_CNAME) {
                readName(message, rdataOffset)?.let { cnameTargets.add(it.name.lowercase()) }
            }
            val isOwner = read.name.equals(expected, ignoreCase = true) ||
                cnameTargets.any { read.name.equals(it, ignoreCase = true) }
            if (type == TYPE_TLSA && isOwner) {
                records.add(ResourceRecord(read.name, type, klass, ttl, rdata))
            }
        }
        return records
    }

    private fun encodeName(name: String): ByteArray {
        val normalized = normalizeName(name)
        val labels = normalized.split('.')
        val out = ArrayList<Byte>()
        for (label in labels) {
            if (label.isEmpty() || label.length > 63) throw MalformedException("invalid DNS label")
            out.add(label.length.toByte())
            for (ch in label) out.add(ch.code.toByte())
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
                    if (jumps > 64 || pointer >= offset) return null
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

    private fun skipName(message: ByteArray, start: Int): Int =
        readName(message, start)?.next ?: throw MalformedException("invalid DNS name")

    private fun u16(value: Int): ByteArray = byteArrayOf(
        ((value shr 8) and 0xFF).toByte(),
        (value and 0xFF).toByte(),
    )

    private fun readU16(message: ByteArray, offset: Int): Int {
        if (offset + 2 > message.size) throw MalformedException("DNS message too short")
        return ((message[offset].toInt() and 0xFF) shl 8) or (message[offset + 1].toInt() and 0xFF)
    }

    private fun readU32(message: ByteArray, offset: Int): Long {
        if (offset + 4 > message.size) throw MalformedException("DNS message too short")
        return ((message[offset].toLong() and 0xFF) shl 24) or
            ((message[offset + 1].toLong() and 0xFF) shl 16) or
            ((message[offset + 2].toLong() and 0xFF) shl 8) or
            (message[offset + 3].toLong() and 0xFF)
    }
}

