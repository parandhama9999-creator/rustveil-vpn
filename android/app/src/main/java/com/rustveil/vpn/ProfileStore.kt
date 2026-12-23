package com.rustveil.vpn

import android.content.Context
import android.net.Uri
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject

data class VpnProfile(
    val id: String,
    val name: String,
    val region: String,
    val serverAddr: String,
    val psk: String,
    val dohUrl: String = "https://1.1.1.1/dns-query",
    val obfsPaddingMax: Int = 48,
    val enabled: Boolean = true,
) {
    fun isConfigured(): Boolean {
        if (serverAddr.isBlank() || serverAddr.contains("example.com")) return false
        if (!serverAddr.contains(":")) return false
        if (psk.isBlank() || psk.contains("REPLACE_WITH")) return false
        return runCatching { Base64.decode(psk.trim(), Base64.DEFAULT).size == 32 }.getOrDefault(false)
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("region", region)
        put("server_addr", serverAddr)
        put("psk", psk)
        put("doh_url", dohUrl)
        put("obfs_padding_max", obfsPaddingMax)
        put("enabled", enabled)
    }

    companion object {
        fun fromJson(obj: JSONObject): VpnProfile = VpnProfile(
            id = obj.getString("id"),
            name = obj.optString("name", obj.getString("id")),
            region = obj.optString("region", ""),
            serverAddr = obj.getString("server_addr"),
            psk = obj.getString("psk"),
            dohUrl = obj.optString("doh_url", "https://1.1.1.1/dns-query"),
            obfsPaddingMax = obj.optInt("obfs_padding_max", 48),
            enabled = obj.optBoolean("enabled", true),
        )

        /** Parses a `rustveil://host:port?psk=BASE64&name=...&region=...&doh=...` import link. */
        fun fromUri(raw: String): VpnProfile? {
            val trimmed = raw.trim()
            if (!trimmed.startsWith("rustveil://")) return null
            val uri = Uri.parse(trimmed)
            val host = uri.host?.takeIf { it.isNotBlank() } ?: return null
            val port = if (uri.port > 0) uri.port else 8443
            val serverAddr = if (host.contains(":")) "[$host]:$port" else "$host:$port"
            val psk = uri.getQueryParameter("psk")?.trim()?.takeIf { it.isNotBlank() } ?: return null
            val decoded = runCatching { Base64.decode(psk, Base64.DEFAULT) }.getOrNull() ?: return null
            if (decoded.size != 32) return null

            val name = uri.getQueryParameter("name")?.trim()?.ifEmpty { null } ?: "VPS ($host)"
            val region = uri.getQueryParameter("region")?.trim()?.uppercase()?.ifEmpty { "VPS" } ?: "VPS"
            val doh = uri.getQueryParameter("doh")?.trim()?.ifEmpty { "https://1.1.1.1/dns-query" }
                ?: "https://1.1.1.1/dns-query"
            val id = name.lowercase().replace(Regex("[^a-z0-9]+"), "-").trim('-') + "-" + (System.currentTimeMillis() % 10000)

            return VpnProfile(
                id = id,
                name = name,
                region = region,
                serverAddr = serverAddr,
                psk = psk,
                dohUrl = doh,
                obfsPaddingMax = 48,
                enabled = true,
            )
        }
    }
}

class ProfileStore(context: Context) {
    private val prefs = context.getSharedPreferences("rustveil_prefs", Context.MODE_PRIVATE)

    fun loadProfiles(): List<VpnProfile> {
        val raw = prefs.getString("profiles", null) ?: return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            (0 until arr.length())
                .map { VpnProfile.fromJson(arr.getJSONObject(it)) }
                .filter { !it.serverAddr.contains("example.com") && !it.psk.contains("REPLACE_WITH") }
        }.getOrElse { emptyList() }
    }

    fun saveProfiles(profiles: List<VpnProfile>) {
        val arr = JSONArray()
        profiles.forEach { arr.put(it.toJson()) }
        prefs.edit().putString("profiles", arr.toString()).apply()
    }

    var activeProfileId: String
        get() = prefs.getString("active_profile_id", null)
            ?: loadProfiles().firstOrNull()?.id
            ?: ""
        set(value) = prefs.edit().putString("active_profile_id", value).apply()

    fun activeProfile(): VpnProfile? {
        val list = loadProfiles()
        return list.firstOrNull { it.id == activeProfileId } ?: list.firstOrNull()
    }

    var killSwitchEnabled: Boolean
        get() = prefs.getBoolean("kill_switch", true)
        set(value) = prefs.edit().putBoolean("kill_switch", value).apply()

    var dohEnabled: Boolean
        get() = prefs.getBoolean("doh_enabled", true)
        set(value) = prefs.edit().putBoolean("doh_enabled", value).apply()

    fun buildClientConfigJson(): String {
        val profiles = loadProfiles()
        val arr = JSONArray()
        profiles.forEach { arr.put(it.toJson()) }
        val activeId = profiles.firstOrNull { it.id == activeProfileId }?.id
            ?: profiles.firstOrNull()?.id
            ?: ""

        return JSONObject().apply {
            put("local_socks_addr", "127.0.0.1:1080")
            put("local_dns_addr", "127.0.0.1:1053")
            put("web_ui_addr", "127.0.0.1:9090")
            put("kill_switch", killSwitchEnabled)
            put("doh_enabled", dohEnabled)
            put("auto_reconnect", true)
            put("connect_timeout_secs", 10)
            put("active_profile_id", activeId)
            put("profiles", arr)
        }.toString()
    }
}
