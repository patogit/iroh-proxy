package app.irohproxy

import android.content.Context

/** The Rust client (android/native). Calls block on network I/O: never call from the main thread. */
object Native {
    init {
        System.loadLibrary("iroh_proxy_android")
    }

    /** Must run before the others; idempotent. */
    external fun init(context: Context)

    /** This device's id, creating its key at [keyPath] if needed. */
    external fun clientId(keyPath: String): String

    /** Redeems the invite code found in [text] (see [Invite]); returns the server's id. Throws if
     *  the server refuses it. */
    external fun redeem(keyPath: String, text: String): String

    /** The server's listing: its services (see [Svc.parse]) and name (see [serverName]). */
    external fun services(keyPath: String, server: String): String

    /** Forwards each service in [spec] (see [spec]), replacing earlier forwards. Returns
     *  `<server> tcp|udp <local addr or -> <name>` lines. */
    external fun start(keyPath: String, spec: String): String

    /** Serves the VPN interface [fd] (taking ownership), routing the started services' hostnames. */
    external fun startVpn(fd: Int): String

    /** The real network's DNS servers, one IP per line, for names the VPN doesn't answer. */
    external fun setDns(servers: String)

    /** The relay to prefer over n0's public ones ("" for none): a URL, or a host for https.
     *  Applies to the next connection; throws if it isn't valid. */
    external fun setRelay(url: String): String

    /** Each connected server's path: `<server> direct|relay <addr> <rtt ms>` lines. */
    external fun paths(): String

    external fun stop()
}

/** How the connection to a server travels: directly to [addr] (ip:port), or via the relay [addr]. */
data class PathInfo(val relay: Boolean, val addr: String, val rttMs: Long) {
    companion object {
        /** [Native.paths] output, by server id. */
        fun parse(text: String): Map<String, PathInfo> = text.lines().mapNotNull { l ->
            val p = l.split(' ')
            if (p.size != 4) return@mapNotNull null
            p[0] to PathInfo(p[1] == "relay", p[2], p[3].toLongOrNull() ?: return@mapNotNull null)
        }.toMap()
    }
}

/** A server the user added; [name] is their own label for it. */
data class Server(val id: String, val name: String) {
    /** The user's name for it, else the one it advertises, else the start of its id. */
    fun label(advertised: String?) = name.ifBlank { advertised?.ifBlank { null } ?: (id.take(12) + "…") }
}

/** The server's own name from its listing, if it has one. */
fun serverName(listing: String) = listing.lines().firstOrNull { it.startsWith("name ") }?.removePrefix("name ")

/** An invite code (`<server id>.<token>[@<relay host[:port]>]`) found anywhere in a pasted message. */
object Invite {
    private val CODE = Regex("([0-9a-fA-F]{64})\\.([0-9a-fA-F]{32})(?:@([A-Za-z0-9.-]*[A-Za-z0-9](?::[0-9]+)?))?")

    /** The server id of the invite in [text], if there is one. */
    fun server(text: String) = CODE.find(text)?.groupValues?.get(1)?.lowercase()

    /** The server's relay named in the invite in [text], as a URL, if there is one. */
    fun relay(text: String) = CODE.find(text)?.groupValues?.get(3)?.ifEmpty { null }?.let { "https://$it" }
}

/** A service offered by [server]; [port] is its suggested local port. [hostnames] are reached
 *  through the VPN; a [dns] service becomes the phone's DNS server while connected. An [exit]
 *  entry stands for the server being an exit node: all other traffic goes out through it. */
data class Svc(
    val server: String,
    val udp: Boolean,
    val port: Int,
    val name: String,
    val hostnames: List<String> = emptyList(),
    val dns: Boolean = false,
    val exit: Boolean = false,
) {
    /** Unique across servers; also how [Native.start] reports this service's forward. */
    val key get() = if (exit) "$server exit" else "$server ${if (udp) "udp" else "tcp"} $name"
    val needsVpn get() = exit || hostnames.isNotEmpty() || (dns && !udp)

    /** This service in the listing format, forwarded on local [port]. */
    fun lines(port: Int) = if (exit) "exit\n" else buildString {
        append("${if (udp) "udp" else "tcp"} $port $name\n")
        hostnames.forEach { append("host $it $name\n") }
        if (dns) append("dns $name\n")
    }

    companion object {
        /** What [Native.start] takes: each server's chosen services, on the given local ports. */
        fun spec(chosen: List<Svc>, port: (Svc) -> Int) = chosen.groupBy { it.server }.entries.joinToString("") {
            (server, svcs) -> "server $server\n" + svcs.joinToString("") { it.lines(port(it)) }
        }

        /** Parses [server]'s listing: `tcp|udp <port> <name>`, `host <pattern> <name>`,
         *  `dns <name>` and `exit` lines. */
        fun parse(text: String, server: String): List<Svc> {
            val svcs = mutableListOf<Svc>()
            val hosts = mutableListOf<Pair<String, String>>()
            var dns: String? = null
            var exit = false
            for (l in text.lines()) {
                if (l == "exit") {
                    exit = true
                    continue
                }
                if (l.startsWith("dns ")) {
                    dns = l.removePrefix("dns ")
                    continue
                }
                val p = l.split(' ', limit = 3)
                if (p.size != 3) continue
                when (p[0]) {
                    "tcp", "udp" -> p[1].toIntOrNull()?.let { svcs += Svc(server, p[0] == "udp", it, p[2]) }
                    "host" -> hosts += p[1] to p[2]
                }
            }
            return svcs.map { s ->
                s.copy(hostnames = hosts.filter { it.second == s.name }.map { it.first }, dns = !s.udp && s.name == dns)
            } + listOfNotNull(Svc(server, udp = false, port = 0, name = "exit", exit = true).takeIf { exit })
        }
    }
}

class Prefs(ctx: Context) {
    private val p = ctx.getSharedPreferences("settings", Context.MODE_PRIVATE)
    val keyPath: String = ctx.filesDir.resolve("client.key").path

    /** One `id<TAB>name` line per server; older versions stored a single "server". */
    var servers: List<Server>
        get() = p.getString("servers", null)
            ?.lines()?.filter { it.isNotBlank() }?.map { Server(it.substringBefore('\t'), it.substringAfter('\t', "")) }
            ?: listOfNotNull(p.getString("server", null)?.takeIf { it.isNotBlank() }?.let { Server(it, "") })
        set(v) = p.edit().putString("servers", v.joinToString("\n") { "${it.id}\t${it.name}" }).remove("server").apply()

    /** The relay to prefer over n0's ("" for none); see [Native.setRelay]. */
    var relay: String
        get() = p.getString("relay", "")!!
        set(v) = p.edit().putString("relay", v.trim()).apply()

    /** The user's local port override for a service, if any. */
    fun port(svc: Svc): Int? = if (p.contains("port:${svc.key}")) p.getInt("port:${svc.key}", 0) else null
    fun setPort(svc: Svc, port: Int?) = p.edit().apply {
        if (port == null || port == svc.port) remove("port:${svc.key}") else putInt("port:${svc.key}", port)
    }.apply()

    /** What to forward again after a reboot or a restart by the system; null when the user
     *  disconnected, or connected with the VPN. */
    var resumeSpec: String?
        get() = p.getString("resume_spec", null)
        set(v) = p.edit().putString("resume_spec", v).apply()

    /** Package names of apps whose traffic (and DNS) skips the VPN, e.g. Android Auto. */
    var excludedApps: Set<String>
        get() = p.getStringSet("excluded_apps", null).orEmpty()
        set(v) = p.edit().putStringSet("excluded_apps", v).apply()

    /** Services are on until turned off; an exit node is off until turned on. */
    fun enabled(svc: Svc) = p.getBoolean("on:${svc.key}", !svc.exit)
    fun setEnabled(svc: Svc, on: Boolean) = p.edit().putBoolean("on:${svc.key}", on).apply()
}
