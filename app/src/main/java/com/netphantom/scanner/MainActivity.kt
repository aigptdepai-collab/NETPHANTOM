package com.netphantom.scanner

import android.app.Activity
import android.os.Bundle
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.wifi.WifiManager
import android.view.View
import android.widget.*
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import java.io.BufferedReader
import java.io.InputStreamReader
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

data class PortFinding(val host: String, val port: Int, val service: String, val risk: String)
data class HostFinding(val address: String, val responsiveProbeCount: Int)

class MainActivity : Activity() {
    private val bg = Color.rgb(9, 12, 22)
    private val panel = Color.rgb(20, 27, 43)
    private val purple = Color.rgb(157, 93, 255)
    private val cyan = Color.rgb(65, 220, 220)
    private val white = Color.rgb(239, 244, 255)
    private val muted = Color.rgb(151, 164, 187)
    private val executor = Executors.newFixedThreadPool(24)
    private lateinit var output: TextView
    private lateinit var targetInput: EditText
    private lateinit var portsInput: EditText
    private lateinit var scanButton: Button
    private lateinit var discoveryButton: Button
    private lateinit var auditButton: Button
    private lateinit var exportButton: Button
    private lateinit var progress: ProgressBar
    private var lastPorts: List<PortFinding> = emptyList()
    private var lastHosts: List<HostFinding> = emptyList()
    private var lastAction = "none"
    private var pendingJson = ""
    private var lastWebAudit = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = bg
        window.navigationBarColor = bg
        buildScreen()
    }

    private fun buildScreen() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bg)
            setPadding(dp(18), dp(16), dp(18), dp(14))
        }
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scroll.addView(content)

        content.addView(TextView(this).apply {
            text = "NETPHANTOM"
            textSize = 26f
            setTextColor(white)
            typeface = Typeface.create("sans-serif-black", Typeface.BOLD)
        })
        content.addView(label("NETWORK RECONNAISSANCE  •  v0.3.0", cyan, 11f))
        content.addView(space(14))
        content.addView(TextView(this).apply {
            text = "Network Security Toolkit"
            textSize = 21f
            setTextColor(white)
            typeface = Typeface.DEFAULT_BOLD
        })
        content.addView(label("کشف دستگاه‌ها، بررسی پورت‌ها و ارزیابی اولیه ریسک", muted, 13f))
        content.addView(space(14))
        content.addView(infoCard("محدوده مجاز", "فقط IPv4 خصوصی و شبکه‌ای که مالک آن هستید یا مجوز بررسی‌اش را دارید. محدوده حداکثر /24 است."))
        content.addView(space(14))
        content.addView(label("TARGET IPv4 / CIDR", muted, 11f))
        targetInput = EditText(this).apply {
            setSingleLine(true)
            hint = "مثال: 192.168.1.1 یا 192.168.1.0/24"
            setHintTextColor(muted); setTextColor(white); textSize = 14f
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(panel); setText("192.168.1.1")
        }
        content.addView(targetInput, matchWrap())
        content.addView(space(10))
        content.addView(label("TCP PORTS (comma separated, max 32)", muted, 11f))
        portsInput = EditText(this).apply {
            setSingleLine(true)
            hint = "22,80,443,445,8080"
            setHintTextColor(muted); setTextColor(white); textSize = 14f
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(panel)
            setText("21,22,23,53,80,110,139,143,443,445,554,3306,3389,8080")
        }
        content.addView(portsInput, matchWrap())
        content.addView(space(12))
        scanButton = actionButton("SCAN TARGET PORTS", purple) { startPortScan() }
        content.addView(scanButton, matchWrap())
        discoveryButton = actionButton("DISCOVER LOCAL DEVICES", Color.rgb(35, 115, 145)) { startDiscovery() }
        content.addView(discoveryButton, matchWrap())
        auditButton = actionButton("WEB SECURITY AUDIT  •  PRIVATE HOST", Color.rgb(132, 75, 35)) { startWebAudit() }
        content.addView(auditButton, matchWrap())
        exportButton = actionButton("EXPORT LAST SCAN AS JSON", Color.rgb(47, 75, 105)) { exportJson() }
        exportButton.isEnabled = false
        content.addView(exportButton, matchWrap())
        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            visibility = View.GONE
            progressTintList = android.content.res.ColorStateList.valueOf(cyan)
        }
        content.addView(progress, matchWrap())
        content.addView(space(14))
        content.addView(label("LOCAL NETWORK", cyan, 12f))
        content.addView(TextView(this).apply {
            text = getLocalNetworkInfo()
            textSize = 12f; setTextColor(white)
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(panel)
        }, matchWrap())
        content.addView(space(14))
        content.addView(label("SCAN RESULTS", cyan, 12f))
        output = TextView(this).apply {
            text = "آماده‌به‌کار. ابتدا محدوده شبکه خصوصی خود را وارد کنید."
            textSize = 12f; setTextColor(white)
            setPadding(dp(14), dp(14), dp(14), dp(14))
            setBackgroundColor(panel); typeface = Typeface.MONOSPACE
        }
        content.addView(output, LinearLayout.LayoutParams(-1, dp(300)))
        content.addView(space(12))
        content.addView(label("باز بودن پورت به معنی وجود آسیب‌پذیری نیست. عدم پاسخ نیز لزوماً به معنی بسته بودن پورت نیست؛ فایروال می‌تواند اتصال را فیلتر کند.", muted, 11f))
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }

    private fun startPortScan() {
        val hosts = parseTargets(targetInput.text.toString().trim())
        val ports = parsePorts(portsInput.text.toString())
        if (hosts == null) { output.text = "خطا: فقط IPv4 خصوصی و CIDR از /24 تا /32 مجاز است."; return }
        if (ports.isEmpty()) { output.text = "خطا: پورت معتبر بین 1 تا 65535 وارد کنید."; return }
        setBusy(true); lastAction = "port_scan"
        output.text = "در حال اسکن ${hosts.size} میزبان و ${ports.size} پورت…"
        val findings = java.util.Collections.synchronizedList(mutableListOf<PortFinding>())
        val completed = AtomicInteger(0)
        val total = hosts.size * ports.size
        for (host in hosts) for (port in ports) executor.execute {
            if (isPortOpen(host, port)) findings.add(PortFinding(host, port, serviceName(port), riskForPort(port)))
            if (completed.incrementAndGet() == total) runOnUiThread {
                lastPorts = findings.sortedWith(compareBy<PortFinding> { it.host }.thenBy { it.port })
                lastHosts = emptyList(); exportButton.isEnabled = true; setBusy(false)
                renderPortResults(lastPorts, hosts.size, ports.size)
            }
        }
    }

    private fun startDiscovery() {
        val hosts = parseTargets(targetInput.text.toString().trim())
        if (hosts == null) { output.text = "خطا: فقط IPv4 خصوصی و CIDR از /24 تا /32 مجاز است."; return }
        setBusy(true); lastAction = "device_discovery"
        output.text = "در حال کشف میزبان‌ها…\nبرای هر IP چند پورت متداول بررسی می‌شود."
        val probes = listOf(22, 53, 80, 443, 445, 554, 8080)
        val counts = java.util.concurrent.ConcurrentHashMap<String, AtomicInteger>()
        val completed = AtomicInteger(0)
        val total = hosts.size * probes.size
        for (host in hosts) for (port in probes) executor.execute {
            if (isPortOpen(host, port)) counts.computeIfAbsent(host) { AtomicInteger(0) }.incrementAndGet()
            if (completed.incrementAndGet() == total) runOnUiThread {
                lastHosts = counts.entries.map { HostFinding(it.key, it.value.get()) }.sortedBy { it.address }
                lastPorts = emptyList(); exportButton.isEnabled = true; setBusy(false)
                val report = StringBuilder("کشف شبکه کامل شد\nمیزبان‌های دارای پاسخ: ${lastHosts.size}\n\n")
                if (lastHosts.isEmpty()) report.append("هیچ دستگاهی از طریق پورت‌های آزمایشی پاسخ نداد. فایروال ممکن است پاسخ را مسدود کند.")
                else lastHosts.forEach { report.append("● ${it.address}   پاسخ‌گویی به ${it.responsiveProbeCount} پورت آزمایشی\n") }
                output.text = report.toString()
            }
        }
    }

    private fun startWebAudit() {
        val hosts = parseTargets(targetInput.text.toString().trim())
        if (hosts == null || hosts.size != 1) {
            output.text = "برای ممیزی وب فقط یک IPv4 خصوصی وارد کنید؛ CIDR یا محدوده چنددستگاهی مجاز نیست."
            return
        }
        val host = hosts.single()
        setBusy(true)
        lastAction = "web_security_audit"
        lastWebAudit = ""
        lastPorts = emptyList()
        lastHosts = emptyList()
        output.text = "در حال بررسی فقط پاسخ‌های HTTP/HTTPS روی $host ..."

        executor.execute {
            val report = StringBuilder("NETPHANTOM WEB SECURITY AUDIT\nهدف خصوصی: $host\n\n")
            val checks = listOf(Triple(80, false, "HTTP"), Triple(443, true, "HTTPS"), Triple(8080, false, "HTTP-ALT"))
            for ((port, secure, label) in checks) {
                try {
                    val (status, headerMap) = fetchResponseHeaders(host, port, secure)
                    report.append("[$label:$port] HTTP $status\n")
                    val checksToRun = listOf(
                        "strict-transport-security" to "HSTS",
                        "content-security-policy" to "CSP",
                        "x-content-type-options" to "X-Content-Type-Options",
                        "x-frame-options" to "X-Frame-Options",
                        "referrer-policy" to "Referrer-Policy",
                        "permissions-policy" to "Permissions-Policy"
                    )
                    for ((key, headerLabel) in checksToRun) {
                        if (key == "strict-transport-security" && !secure) continue
                        report.append(if (headerMap.containsKey(key)) "  [+] $headerLabel موجود است\n" else "  [-] $headerLabel در پاسخ دیده نشد\n")
                    }
                    headerMap["server"]?.takeIf { it.isNotBlank() }?.let {
                        report.append("  [i] Server header: $it  (ممکن است اطلاعات نسخه افشا کند)\n")
                    }
                    headerMap["x-powered-by"]?.takeIf { it.isNotBlank() }?.let {
                        report.append("  [!] X-Powered-By: $it  (اطلاعات فناوری افشا می‌شود)\n")
                    }
                    if (!secure && status in 200..399) {
                        report.append("  [!] این endpoint از HTTP بدون رمزنگاری پاسخ داد؛ HTTPS را بررسی کنید.\n")
                    }
                    report.append("\n")
                } catch (e: Exception) {
                    report.append("[$label:$port] اتصال/پاسخ قابل ارزیابی نبود: ${e.javaClass.simpleName}\n")
                    report.append("  این خطا به‌تنهایی اثبات آسیب‌پذیری نیست.\n\n")
                }
            }
            report.append("یادآوری: نبودن یک هدر به‌تنهایی اثبات آسیب‌پذیری نیست؛ نتیجه نیازمند بررسی دستی است.")
            val finalReport = report.toString()
            runOnUiThread {
                lastWebAudit = finalReport
                setBusy(false)
                output.text = finalReport
                exportButton.isEnabled = true
            }
        }
    }

    private fun fetchResponseHeaders(host: String, port: Int, secure: Boolean): Pair<Int, Map<String, String>> {
        if (secure) {
            val connection = (URL("https://$host:$port/").openConnection() as HttpsURLConnection).apply {
                requestMethod = "HEAD"
                connectTimeout = 2500
                readTimeout = 2500
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", "NETPHANTOM-Authorized-Audit/0.3")
            }
            try {
                val headers = connection.headerFields.entries
                    .filter { it.key != null }
                    .associate { it.key!!.lowercase(Locale.US) to (it.value?.joinToString(", ") ?: "") }
                return Pair(connection.responseCode, headers)
            } finally {
                connection.disconnect()
            }
        }

        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), 2500)
            socket.soTimeout = 2500
            val request = "HEAD / HTTP/1.1\r\nHost: $host\r\nConnection: close\r\nUser-Agent: NETPHANTOM-Authorized-Audit/0.3\r\n\r\n"
            socket.getOutputStream().write(request.toByteArray(Charsets.ISO_8859_1))
            val reader = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.ISO_8859_1))
            val statusLine = reader.readLine() ?: throw IllegalStateException("Empty HTTP response")
            val status = statusLine.split(" ").getOrNull(1)?.toIntOrNull()
                ?: throw IllegalStateException("Invalid HTTP status")
            val headers = linkedMapOf<String, String>()
            while (true) {
                val line = reader.readLine() ?: break
                if (line.isEmpty()) break
                val separator = line.indexOf(':')
                if (separator > 0) headers[line.substring(0, separator).trim().lowercase(Locale.US)] =
                    line.substring(separator + 1).trim()
            }
            return Pair(status, headers)
        }
    }

    private fun renderPortResults(items: List<PortFinding>, hostCount: Int, portCount: Int) {
        val text = StringBuilder("اسکن کامل شد\nمیزبان‌ها: $hostCount  |  پورت‌ها: $portCount\nپورت‌های پاسخ‌گو: ${items.size}\n\n")
        if (items.isEmpty()) text.append("هیچ پورت انتخاب‌شده‌ای اتصال را نپذیرفت. این نتیجه تضمین امنیت نیست.")
        items.forEach { text.append("● ${it.host}:${it.port}  ${it.service}\n   ارزیابی اولیه: ${it.risk}\n") }
        output.text = text.toString()
    }

    private fun setBusy(busy: Boolean) {
        scanButton.isEnabled = !busy; discoveryButton.isEnabled = !busy; auditButton.isEnabled = !busy
        progress.visibility = if (busy) View.VISIBLE else View.GONE
        progress.isIndeterminate = busy
    }

    private fun isPortOpen(host: String, port: Int): Boolean = try {
        Socket().use { it.connect(InetSocketAddress(host, port), 550) }; true
    } catch (_: Exception) { false }

    private fun serviceName(port: Int): String = when (port) {
        21 -> "FTP"; 22 -> "SSH"; 23 -> "TELNET"; 25 -> "SMTP"; 53 -> "DNS"
        80 -> "HTTP"; 110 -> "POP3"; 139 -> "NETBIOS"; 143 -> "IMAP"
        443 -> "HTTPS"; 445 -> "SMB"; 554 -> "RTSP"; 3306 -> "MYSQL"
        3389 -> "RDP"; 5432 -> "POSTGRESQL"; 8080 -> "HTTP-ALT"
        else -> "UNKNOWN"
    }

    private fun riskForPort(port: Int): String = when (port) {
        23, 445, 3389 -> "بالا – بررسی دسترسی و محدودسازی توصیه می‌شود"
        21, 110, 143, 3306, 5432 -> "متوسط – نوع سرویس و رمزنگاری را بررسی کنید"
        22, 80, 443, 8080 -> "نیازمند بررسی پیکربندی"
        else -> "نامشخص – نیازمند بررسی دستی"
    }

    private fun parsePorts(raw: String): List<Int> =
        raw.split(",").mapNotNull { it.trim().toIntOrNull() }.filter { it in 1..65535 }.distinct().take(32)

    private fun parseTargets(raw: String): List<String>? {
        val parts = raw.split("/")
        if (parts.size > 2) return null
        val octets = parts[0].split(".").mapNotNull { it.toIntOrNull() }
        if (octets.size != 4 || octets.any { it !in 0..255 }) return null
        val a = octets[0]; val b = octets[1]
        if (!(a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168))) return null
        val prefix = if (parts.size == 2) parts[1].toIntOrNull() ?: return null else 32
        if (prefix !in 24..32) return null
        val base = octets[0] * 16777216L + octets[1] * 65536L + octets[2] * 256L + octets[3]
        val hostBits = 32 - prefix; val count = 1 shl hostBits
        val mask = (0xFFFFFFFFL shl hostBits) and 0xFFFFFFFFL
        val network = base and mask
        return (0 until count).map { offset ->
            val value = network + offset
            "${(value shr 24) and 255}.${(value shr 16) and 255}.${(value shr 8) and 255}.${value and 255}"
        }.filterIndexed { index, _ -> if (prefix <= 30) index != 0 && index != count - 1 else true }
    }

    private fun getLocalNetworkInfo(): String = try {
        val wifi = applicationContext.getSystemService(WIFI_SERVICE) as WifiManager
        @Suppress("DEPRECATION")
        val dhcp = wifi.dhcpInfo
        if (dhcp == null || dhcp.ipAddress == 0) "اطلاعات Wi-Fi در دسترس نیست یا متصل نیستید."
        else "IP محلی: ${formatIp(dhcp.ipAddress)}\nGateway: ${formatIp(dhcp.gateway)}\nNetmask: ${formatIp(dhcp.netmask)}"
    } catch (_: Exception) { "امکان خواندن اطلاعات شبکه در این دستگاه وجود ندارد." }

    private fun formatIp(value: Int): String =
        "${value and 255}.${(value shr 8) and 255}.${(value shr 16) and 255}.${(value shr 24) and 255}"

    private fun exportJson() {
        if (lastAction == "none") return
        val root = JSONObject()
        root.put("application", "NETPHANTOM")
        root.put("version", "0.3.0")
        root.put("generated_at", SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssZ", Locale.US).format(Date()))
        root.put("scan_type", lastAction)
        val ports = JSONArray()
        lastPorts.forEach { ports.put(JSONObject().put("host", it.host).put("port", it.port).put("service_guess", it.service).put("heuristic_risk", it.risk)) }
        root.put("port_findings", ports)
        val hosts = JSONArray()
        lastHosts.forEach { hosts.put(JSONObject().put("address", it.address).put("responsive_probe_count", it.responsiveProbeCount)) }
        root.put("discovered_hosts", hosts)
        if (lastWebAudit.isNotBlank()) root.put("web_security_audit", lastWebAudit)
        pendingJson = root.toString(2)
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE); type = "application/json"
            putExtra(Intent.EXTRA_TITLE, "netphantom-report.json")
        }
        startActivityForResult(intent, 4102)
    }

    @Deprecated("Deprecated Android callback retained for compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 4102 && resultCode == RESULT_OK) {
            val uri = data?.data ?: return
            try {
                contentResolver.openOutputStream(uri)?.bufferedWriter()?.use { it.write(pendingJson) }
                output.text = "گزارش JSON ذخیره شد."
            } catch (_: Exception) { output.text = "ذخیره گزارش ناموفق بود." }
        }
    }

    private fun infoCard(title: String, body: String) = TextView(this).apply {
        text = "$title\n$body"; textSize = 12f
        setTextColor(Color.rgb(255, 210, 135))
        setPadding(dp(12), dp(12), dp(12), dp(12))
        setBackgroundColor(Color.rgb(49, 39, 31))
    }
    private fun actionButton(title: String, color: Int, action: () -> Unit) = Button(this).apply {
        text = title; setTextColor(Color.WHITE); setBackgroundColor(color)
        isAllCaps = false; textSize = 13f; setOnClickListener { action() }
    }
    private fun label(text: String, color: Int, size: Float) = TextView(this).apply {
        this.text = text; setTextColor(color); textSize = size
    }
    private fun space(height: Int) = View(this).apply { layoutParams = LinearLayout.LayoutParams(1, dp(height)) }
    private fun matchWrap() = LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(2) }
    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    override fun onDestroy() { executor.shutdownNow(); super.onDestroy() }
}
