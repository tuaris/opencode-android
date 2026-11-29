package ai.opencode.server.dane

/** RFC 6698 certificate usage field. */
enum class DaneUsage(val code: Int) {
    PKIX_TA(0),
    PKIX_EE(1),
    DANE_TA(2),
    DANE_EE(3),
    UNKNOWN(-1),
    ;

    companion object {
        fun fromCode(code: Int): DaneUsage = entries.firstOrNull { it.code == code } ?: UNKNOWN
    }
}

/** RFC 6698 selector field. */
enum class DaneSelector(val code: Int) {
    CERT(0),
    SPKI(1),
    UNKNOWN(-1),
    ;

    companion object {
        fun fromCode(code: Int): DaneSelector = entries.firstOrNull { it.code == code } ?: UNKNOWN
    }
}

/** RFC 6698 matching type field. */
enum class DaneMatchingType(val code: Int) {
    FULL(0),
    SHA256(1),
    SHA512(2),
    UNKNOWN(-1),
    ;

    companion object {
        fun fromCode(code: Int): DaneMatchingType = entries.firstOrNull { it.code == code } ?: UNKNOWN
    }
}

/**
 * One TLSA association. `data` is the certificate association bytes and borrows the caller's
 * buffer.
 */
data class DaneTlsaRecord(
    val usage: DaneUsage,
    val selector: DaneSelector,
    val matchingType: DaneMatchingType,
    val data: ByteArray,
) {
    /**
     * True when the record can take part in verification. Unusable records are skipped, never
     * fatal: PKIX usages, unknown fields, wrong digest lengths and empty data are dropped.
     */
    val isUsable: Boolean
        get() {
            if (usage != DaneUsage.DANE_TA && usage != DaneUsage.DANE_EE) return false
            if (selector != DaneSelector.CERT && selector != DaneSelector.SPKI) return false
            if (data.isEmpty()) return false
            return when (matchingType) {
                DaneMatchingType.FULL -> true
                DaneMatchingType.SHA256 -> data.size == 32
                DaneMatchingType.SHA512 -> data.size == 64
                DaneMatchingType.UNKNOWN -> false
            }
        }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DaneTlsaRecord) return false
        return usage == other.usage &&
            selector == other.selector &&
            matchingType == other.matchingType &&
            data.contentEquals(other.data)
    }

    override fun hashCode(): Int {
        var result = usage.hashCode()
        result = 31 * result + selector.hashCode()
        result = 31 * result + matchingType.hashCode()
        result = 31 * result + data.contentHashCode()
        return result
    }
}
