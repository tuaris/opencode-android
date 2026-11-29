package ai.opencode.server.dane

/** Parses the three-octet TLSA header followed by the certificate association data. */
object DaneTlsaParser {
    fun parseRdata(rdata: ByteArray): DaneTlsaRecord? {
        if (rdata.size < 3) return null
        return DaneTlsaRecord(
            usage = DaneUsage.fromCode(rdata[0].toInt() and 0xFF),
            selector = DaneSelector.fromCode(rdata[1].toInt() and 0xFF),
            matchingType = DaneMatchingType.fromCode(rdata[2].toInt() and 0xFF),
            data = rdata.copyOfRange(3, rdata.size),
        )
    }
}
