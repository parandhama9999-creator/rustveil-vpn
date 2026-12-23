package com.rustveil.vpn

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.widget.*
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import org.json.JSONObject

class MainActivity : AppCompatActivity() {

    private lateinit var store: ProfileStore
    private lateinit var statusText: TextView
    private lateinit var statsText: TextView
    private lateinit var profileSpinner: Spinner
    private lateinit var connectBtn: Button
    private lateinit var killSwitchToggle: Switch
    private lateinit var dohToggle: Switch

    private val handler = Handler(Looper.getMainLooper())
    private var running = false
    private var profiles: List<VpnProfile> = emptyList()

    private val statsTicker = object : Runnable {
        override fun run() {
            refreshStats()
            handler.postDelayed(this, 1500)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = ProfileStore(this)
        profiles = store.loadProfiles()

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 64, 48, 48)
            setBackgroundColor(Color.parseColor("#0B1020"))
        }

        val title = TextView(this).apply {
            text = "RustVeil VPN"
            textSize = 26f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#E6ECFF"))
        }

        statusText = TextView(this).apply {
            text = "DISCONNECTED"
            textSize = 14f
            setTextColor(Color.parseColor("#EF4444"))
            setPadding(0, 8, 0, 32)
        }

        connectBtn = Button(this).apply {
            text = "CONNECT"
            textSize = 16f
            setOnClickListener {
                if (running) stopVpn() else requestVpnPermission()
            }
        }

        val profileLabel = TextView(this).apply {
            text = "Server Profile"
            setTextColor(Color.parseColor("#8EA0C9"))
            setPadding(0, 32, 0, 8)
        }

        profileSpinner = Spinner(this)
        bindProfiles()

        val editProfileBtn = Button(this).apply {
            text = "Add / Edit Server Profile"
            setOnClickListener { showAddProfileDialog() }
        }

        killSwitchToggle = Switch(this).apply {
            text = "Kill Switch (block leaks when dropped)"
            setTextColor(Color.parseColor("#E6ECFF"))
            isChecked = store.killSwitchEnabled
            setPadding(0, 32, 0, 12)
            setOnCheckedChangeListener { _, checked ->
                store.killSwitchEnabled = checked
                runCatching { RustVeilCore.setKillSwitch(checked) }
            }
        }

        dohToggle = Switch(this).apply {
            text = "DNS-over-HTTPS Leak Shield"
            setTextColor(Color.parseColor("#E6ECFF"))
            isChecked = store.dohEnabled
            setPadding(0, 12, 0, 24)
            setOnCheckedChangeListener { _, checked ->
                store.dohEnabled = checked
                runCatching { RustVeilCore.setDohEnabled(checked) }
            }
        }

        statsText = TextView(this).apply {
            text = "TX: 0 B | RX: 0 B\nRTT: — ms | Streams: 0\nDoH Queries: 0 | KS Blocked: 0"
            setTextColor(Color.parseColor("#B9C9F5"))
            setBackgroundColor(Color.parseColor("#141C33"))
            setPadding(32, 32, 32, 32)
            gravity = Gravity.START
            typeface = Typeface.MONOSPACE
        }

        root.addView(title)
        root.addView(statusText)
        root.addView(connectBtn)
        root.addView(profileLabel)
        root.addView(profileSpinner)
        root.addView(editProfileBtn)
        root.addView(killSwitchToggle)
        root.addView(dohToggle)
        root.addView(statsText)

        setContentView(ScrollView(this).apply { addView(root) })
    }

    override fun onResume() {
        super.onResume()
        handler.post(statsTicker)
    }

    override fun onPause() {
        handler.removeCallbacks(statsTicker)
        super.onPause()
    }

    private fun bindProfiles() {
        val labels = profiles.map { "${it.name} (${it.region}) — ${it.serverAddr}" }
        val adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)
        profileSpinner.adapter = adapter
        val idx = profiles.indexOfFirst { it.id == store.activeProfileId }.coerceAtLeast(0)
        profileSpinner.setSelection(idx)
        profileSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                val selected = profiles.getOrNull(pos) ?: return
                if (store.activeProfileId != selected.id) {
                    store.activeProfileId = selected.id
                    if (running) {
                        runCatching { RustVeilCore.switchProfile(selected.id) }
                    }
                }
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
    }

    private fun showAddProfileDialog() {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 24, 48, 0)
        }
        val nameInput = EditText(this).apply { hint = "Profile Name (e.g. Mumbai Fast)" }
        val regionInput = EditText(this).apply { hint = "Region (e.g. IN, SG, DE)" }
        val addrInput = EditText(this).apply { hint = "host:port (e.g. 1.2.3.4:8443)" }
        val pskInput = EditText(this).apply { hint = "Server PSK (base64)" }
        val dohInput = EditText(this).apply {
            hint = "DoH URL"
            setText("https://1.1.1.1/dns-query")
        }
        listOf(nameInput, regionInput, addrInput, pskInput, dohInput).forEach { box.addView(it) }

        AlertDialog.Builder(this)
            .setTitle("Add Server Profile")
            .setView(box)
            .setPositiveButton("Save") { _, _ ->
                val name = nameInput.text.toString().trim()
                val addr = addrInput.text.toString().trim()
                val psk = pskInput.text.toString().trim()
                if (name.isNotEmpty() && addr.isNotEmpty() && psk.isNotEmpty()) {
                    val id = name.lowercase().replace(Regex("[^a-z0-9]+"), "-") + "-" + System.currentTimeMillis() % 1000
                    val updated = profiles + VpnProfile(
                        id = id,
                        name = name,
                        region = regionInput.text.toString().trim().uppercase(),
                        serverAddr = addr,
                        psk = psk,
                        dohUrl = dohInput.text.toString().trim().ifEmpty { "https://1.1.1.1/dns-query" },
                    )
                    store.saveProfiles(updated)
                    profiles = updated
                    store.activeProfileId = id
                    bindProfiles()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun requestVpnPermission() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, REQ_VPN)
        } else {
            startVpn()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN && resultCode == Activity.RESULT_OK) {
            startVpn()
        }
    }

    private fun startVpn() {
        val intent = Intent(this, RustVeilVpnService::class.java).apply {
            action = RustVeilVpnService.ACTION_START
        }
        startService(intent)
        running = true
        connectBtn.text = "DISCONNECT"
    }

    private fun stopVpn() {
        val intent = Intent(this, RustVeilVpnService::class.java).apply {
            action = RustVeilVpnService.ACTION_STOP
        }
        startService(intent)
        running = false
        connectBtn.text = "CONNECT"
    }

    private fun refreshStats() {
        val json = runCatching { JSONObject(RustVeilCore.getStatsJson()) }.getOrNull() ?: return
        val state = json.optString("state", "disconnected")
        statusText.text = state.replace("_", " ").uppercase()
        statusText.setTextColor(
            when (state) {
                "connected" -> Color.parseColor("#22C55E")
                "connecting", "reconnecting" -> Color.parseColor("#F59E0B")
                else -> Color.parseColor("#EF4444")
            }
        )
        val tx = formatBytes(json.optLong("tx_bytes", 0))
        val rx = formatBytes(json.optLong("rx_bytes", 0))
        val rtt = json.optLong("last_latency_ms", 0)
        val active = json.optLong("active_streams", 0)
        val total = json.optLong("total_streams", 0)
        val doh = json.optLong("doh_queries", 0)
        val ksBlocked = json.optLong("blocked_by_kill_switch", 0)
        val err = json.optString("last_error", "")
        statsText.text = buildString {
            appendLine("TX: $tx | RX: $rx")
            appendLine("RTT: ${rtt} ms | Streams: $active / $total")
            appendLine("DoH Queries: $doh | KS Blocked: $ksBlocked")
            appendLine("Web UI: http://127.0.0.1:9090")
            appendLine("Leak Lock: Settings > VPN > Always-on + Block without VPN")
            if (err.isNotEmpty()) append("Last Error: $err")
        }
    }

    private fun formatBytes(b: Long): String {
        if (b < 1024) return "$b B"
        var v = b.toDouble()
        val units = arrayOf("KB", "MB", "GB", "TB")
        var i = -1
        while (v >= 1024 && i < units.lastIndex) {
            v /= 1024.0
            i++
        }
        return "%.2f %s".format(v, units[i])
    }

    companion object {
        private const val REQ_VPN = 42
    }
}
