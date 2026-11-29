package ai.opencode.server.dane

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Live TLSA resolver: a minimal DNS client over the active network. Android exposes no TLSA
 * lookup API, so this asks the network's DNS servers directly and falls back to TCP when the
 * UDP answer is truncated. A failed lookup returns no records, which selects PKIX fallback.
 */
internal class AndroidDaneTlsaResolver(private val context: Context) : DaneTlsaResolver {
    override suspend fun resolve(host: String, port: Int): List<DaneTlsaRecord> = withContext(Dispatchers.IO) {
        val name = DaneDnsMessage.queryName(host, port)
        val id = (0..0xFFFF).random()
        val query = DaneDnsMessage.buildQuery(name, DaneDnsMessage.TYPE_TLSA, id)
        val network = connectivityManager().activeNetwork ?: return@withContext emptyList()
        val servers = connectivityManager().getLinkProperties(network)?.dnsServers.orEmpty()
        for (server in servers) {
            val records = queryServer(network, server, query, id, name)
            if (records != null) return@withContext records
        }
        emptyList()
    }

    private fun connectivityManager(): ConnectivityManager =
        context.getSystemService(ConnectivityManager::class.java)

    private fun queryServer(
        network: Network,
        server: InetAddress,
        query: ByteArray,
        id: Int,
        name: String,
    ): List<DaneTlsaRecord>? {
        try {
            val udp = queryUDP(network, server, query)
            if (udp != null) return parseTLSA(udp, id, name)
        } catch (_: DaneDnsMessage.TruncatedException) {
            val tcp = queryTCP(network, server, query)
            if (tcp != null) return parseTLSA(tcp, id, name)
        } catch (_: Exception) {
            // Try the next server.
        }
        return try {
            val tcp = queryTCP(network, server, query)
            if (tcp != null) parseTLSA(tcp, id, name) else null
        } catch (_: Exception) {
            null
        }
    }

    private fun queryUDP(network: Network, server: InetAddress, query: ByteArray): ByteArray? {
        DatagramSocket().use { socket ->
            socket.soTimeout = TIMEOUT_MILLIS
            network.bindSocket(socket)
            socket.send(DatagramPacket(query, query.size, InetSocketAddress(server, DNS_PORT)))
            val buffer = ByteArray(MAX_DNS_MESSAGE)
            val packet = DatagramPacket(buffer, buffer.size)
            socket.receive(packet)
            return buffer.copyOf(packet.length)
        }
    }

    private fun queryTCP(network: Network, server: InetAddress, query: ByteArray): ByteArray? {
        Socket().use { socket ->
            socket.soTimeout = TIMEOUT_MILLIS
            network.bindSocket(socket)
            socket.connect(InetSocketAddress(server, DNS_PORT), TIMEOUT_MILLIS)
            socket.getOutputStream().write(u16(query.size) + query)
            val lengthBytes = readExactly(socket, 2)
            val length = ((lengthBytes[0].toInt() and 0xFF) shl 8) or (lengthBytes[1].toInt() and 0xFF)
            return readExactly(socket, length)
        }
    }

    private fun parseTLSA(message: ByteArray, id: Int, name: String): List<DaneTlsaRecord> {
        val records = DaneDnsMessage.parseAnswers(message, id, name) ?: return emptyList()
        return records.filter { it.type == DaneDnsMessage.TYPE_TLSA }
            .mapNotNull { DaneTlsaParser.parseRdata(it.rdata) }
    }

    private fun readExactly(socket: Socket, count: Int): ByteArray {
        val buffer = ByteArray(count)
        var read = 0
        while (read < count) {
            val n = socket.getInputStream().read(buffer, read, count - read)
            if (n < 0) throw Exception("short DNS TCP read")
            read += n
        }
        return buffer
    }

    private fun u16(value: Int): ByteArray = byteArrayOf(
        ((value shr 8) and 0xFF).toByte(),
        (value and 0xFF).toByte(),
    )

    private companion object {
        const val DNS_PORT = 53
        const val TIMEOUT_MILLIS = 2_000
        const val MAX_DNS_MESSAGE = 8 * 1024
    }
}
