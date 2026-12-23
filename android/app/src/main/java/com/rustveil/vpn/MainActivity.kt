package com.rustveil.vpn

import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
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
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import org.json.JSONObject

class MainActivity : AppCompatActivity() {

    private lateinit var store: ProfileStore
    private lateinit var statusText: TextView
    private lateinit var hintText: TextView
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
            setPadding(48, 48, 48, 48)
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
            setPadding(0, 8, 0, 16)
        }

        hintText = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#F59E0B"))
            setBackgroundColor(Color.parseColor("#1E243B"))
            setPadding(28, 22, 28, 22)
        }

        connectBtn = Button(this).apply {
            text = "CONNECT"
            textSize = 16f
            setOnClickListener {
                if (running) stopVpn() else tryConnect()
            }
        }

        val profileLabel = TextView(this).apply {
            text = "Server Profile"
            setTextColor(Color.parseColor("#8EA0C9"))
            setPadding(0, 28, 0, 8)
        }

        profileSpinner = Spinner(this)

        val addProfileBtn = Button(this).apply {
            text = "Add Server Profile"
            setOnClickListener { showAddProfileDialog() }
        }

        val importUriBtn = Button(this).apply {
            text = "Paste rustveil:// Link (1-Tap Import)"
            setOnClickListener { showImportUriDialog() }
        }

        val deleteProfileBtn = Button(this).apply {
            text = "Delete Selected Profile"
            setOnClickListener { deleteSelectedProfile() }
        }

        killSwitchToggle = Switch(this).apply {
            text = "Kill Switch (block leaks when dropped)"
            setTextColor(Color.parseColor("#E6ECFF"))
            isChecked = store.killSwitchEnabled
            setPadding(0, 28, 0, 12)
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
        root.addView(hintText)
        root.addView(connectBtn)
        root.addView(profileLabel)
        root.addView(profileSpinner)
        root.addView(addProfileBtn)
        root.addView(importUriBtn)
        root.addView(deleteProfileBtn)
        root.addView(killSwitchToggle)
        root.addView(dohToggle)
        root.addView(statsText)

        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#0B1020"))
            addView(root)
        }
        // Prevent overlap with Android 15 edge-to-edge status bar & navigation bar.
        ViewCompat.setOnApplyWindowInsetsListener(scroll) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
        setContentView(scroll)

        bindProfiles()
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
        if (profiles.isEmpty()) {
            hintText.visibility = View.VISIBLE
            hintText.text = "No server configured yet. Run install-server.sh on your VPS and paste the rustveil:// link or tap Add Server Profile."
            val adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, listOf("— No server profile added —"))
            profileSpinner.adapter = adapter
            profileSpinner.onItemSelectedListener = null
            return
        }
        hintText.visibility = View.GONE
        val labels = profiles.map { "${it.name} (${it.region}) — ${it.serverAddr}" }
        val adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)
        profileSpinner.adapter = adapter
        val idx = profiles.indexOfFirst { it.id == store.activeProfileId }.coerceAtLeast(0)
        profileSpinner.setSelection(idx)
        store.activeProfileId = profiles[idx].id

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

    private fun deleteSelectedProfile() {
        val active = store.activeProfile() ?: return
        val updated = profiles.filterNot { it.id == active.id }
        store.saveProfiles(updated)
        profiles = updated
        store.activeProfileId = updated.firstOrNull()?.id ?: ""
        if (updated.isEmpty() && running) stopVpn()
        bindProfiles()
        Toast.makeText(this, "Deleted '${active.name}'", Toast.LENGTH_SHORT).show()
    }

    private fun showImportUriDialog() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = cm.primaryClip?.getItemAt(0)?.text?.toString()?.trim().orEmpty()

        val input = EditText(this).apply {
            hint = "rustveil://IP:8443?psk=...&name=SG&region=SG"
            if (clip.startsWith("rustveil://")) setText(clip)
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 24, 48, 0)
            addView(input)
        }

        AlertDialog.Builder(this)
            .setTitle("Import rustveil:// Link")
            .setView(box)
            .setPositiveButton("Import") { _, _ ->
                val parsed = VpnProfile.fromUri(input.text.toString())
                if (parsed == null) {
                    Toast.makeText(this, "Invalid rustveil:// link or PSK (need 32-byte base64)", Toast.LENGTH_LONG).show()
                    return@setPositiveButton
                }
                val updated = profiles + parsed
                store.saveProfiles(updated)
                profiles = updated
                store.activeProfileId = parsed.id
                bindProfiles()
                Toast.makeText(this, "Imported '${parsed.name}'", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showAddProfileDialog() {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 24, 48, 0)
        }
        val nameInput = EditText(this).apply { hint = "Profile Name (e.g. Singapore VPS)" }
        val regionInput = EditText(this).apply { hint = "Region (e.g. SG, IN, DE)" }
        val addrInput = EditText(this).apply { hint = "host:port (e.g. 1.2.3.4:8443)" }
        val pskInput = EditText(this).apply { hint = "Server PSK (32-byte base64)" }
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
                val suffix = (System.currentTimeMillis() % 10000).toString()
                val baseId = name.lowercase().replace(Regex("[^a-z0-9]+"), "-").trim('-')
                val id = if (baseId.isEmpty()) "vps-$suffix" else "$baseId-$suffix"
                val candidate = VpnProfile(
                    id = id,
                    name = name.ifEmpty { addr },
                    region = regionInput.text.toString().trim().uppercase().ifEmpty { "VPS" },
                    serverAddr = addr,
                    psk = psk,
                    dohUrl = dohInput.text.toString().trim().ifEmpty { "https://1.1.1.1/dns-query" },
                )
                if (!candidate.isConfigured()) {
                    Toast.makeText(this, "Enter valid IP:PORT and 32-byte base64 PSK from rustveil-server", Toast.LENGTH_LONG).show()
                    return@setPositiveButton
                }
                val updated = profiles + candidate
                store.saveProfiles(updated)
                profiles = updated
                store.activeProfileId = candidate.id
                bindProfiles()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun tryConnect() {
        val active = store.activeProfile()
        if (active == null || !active.isConfigured()) {
            AlertDialog.Builder(this)
                .setTitle("Server Required")
                .setMessage("Add your rustveil-server VPS profile first (tap 'Add Server Profile' or paste the rustveil:// link printed by install-server.sh).")
                .setPositiveButton("Add Profile") { _, _ -> showAddProfileDialog() }
                .setNeutralButton("Paste Link") { _, _ -> showImportUriDialog() }
                .setNegativeButton("Cancel", null)
                .show()
            return
        }
        requestVpnPermission()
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
        statusText.text = "CONNECTING..."
        statusText.setTextColor(Color.parseColor("#F59E0B"))
        connectBtn.text = "DISCONNECT"
        running = true
    }

    private fun stopVpn() {
        val intent = Intent(this, RustVeilVpnService::class.java).apply {
            action = RustVeilVpnService.ACTION_STOP
        }
        startService(intent)
        running = false
        connectBtn.text = "CONNECT"
        statusText.text = "DISCONNECTED"
        statusText.setTextColor(Color.parseColor("#EF4444"))
    }

    private fun refreshStats() {
        val json = runCatching { JSONObject(RustVeilCore.getStatsJson()) }.getOrNull() ?: return
        val state = json.optString("state", "disconnected")
        val isActive = state != "disconnected"
        running = isActive
        connectBtn.text = if (isActive) "DISCONNECT" else "CONNECT"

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
