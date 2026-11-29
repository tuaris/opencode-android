package ai.opencode.server.dane

/** Usability filter and RFC 7671 digest agility for one TLSA RRset. */
object DaneTlsaSet {
    /**
     * Drops unusable records and, per usage and selector pair, keeps Full records and the
     * strongest hash present. SHA-512 outranks SHA-256.
     */
    fun usable(records: List<DaneTlsaRecord>): List<DaneTlsaRecord> {
        val usable = records.filter { it.isUsable }
        val strongest = HashMap<Pair<DaneUsage, DaneSelector>, DaneMatchingType>()
        for (record in usable) {
            val key = record.usage to record.selector
            val current = strongest[key]
            if (current == null || rank(record.matchingType) > rank(current)) {
                strongest[key] = record.matchingType
            }
        }
        return usable.filter { record ->
            record.matchingType == DaneMatchingType.FULL ||
                record.matchingType == strongest[record.usage to record.selector]
        }
    }

    fun hasUsable(records: List<DaneTlsaRecord>): Boolean = usable(records).isNotEmpty()

    private fun rank(matchingType: DaneMatchingType): Int = when (matchingType) {
        DaneMatchingType.SHA512 -> 2
        DaneMatchingType.SHA256 -> 1
        else -> 0
    }
}
