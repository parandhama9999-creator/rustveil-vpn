package com.rustveil.vpn

import android.content.Context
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
    }
}

class ProfileStore(context: Context) {
    private val prefs = context.getSharedPreferences("rustveil_prefs", Context.MODE_PRIVATE)

    fun loadProfiles(): List<VpnProfile> {
        val raw = prefs.getString("profiles", null) ?: return defaultProfiles()
        return runCatching {
            val arr = JSONArray(raw)
            (0 until arr.length()).map { VpnProfile.fromJson(arr.getJSONObject(it)) }
        }.getOrElse { defaultProfiles() }
    }

    fun saveProfiles(profiles: List<VpnProfile>) {
        val arr = JSONArray()
        profiles.forEach { arr.put(it.toJson()) }
        prefs.edit().putString("profiles", arr.toString()).apply()
    }

    var activeProfileId: String
        get() = prefs.getString("active_profile_id", null)
            ?: loadProfiles().firstOrNull()?.id
            ?: "default"
        set(value) = prefs.edit().putString("active_profile_id", value).apply()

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
            ?: profiles.first().id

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

    private fun defaultProfiles(): List<VpnProfile> = listOf(
        VpnProfile(
            id = "sg-primary",
            name = "Singapore Primary",
            region = "SG",
            serverAddr = "your-vps.example.com:8443",
            psk = "REPLACE_WITH_SERVER_PSK_BASE64",
            dohUrl = "https://1.1.1.1/dns-query",
            obfsPaddingMax = 48,
        ),
        VpnProfile(
            id = "de-privacy",
            name = "Frankfurt Privacy",
            region = "DE",
            serverAddr = "your-de-vps.example.com:8443",
            psk = "REPLACE_WITH_SERVER_PSK_BASE64",
            dohUrl = "https://dns.quad9.net/dns-query",
            obfsPaddingMax = 64,
        ),
    )
}
