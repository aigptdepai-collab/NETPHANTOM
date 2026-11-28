package com.netphantom.scanner

import android.app.Activity
import android.os.Bundle
import android.graphics.Color
import android.graphics.Typeface
import android.view.View
import android.widget.*
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

class MainActivity : Activity() {
    private val bg = Color.rgb(9, 12, 22)
    private val panel = Color.rgb(20, 27, 43)
    private val purple = Color.rgb(157, 93, 255)
    private val cyan = Color.rgb(65, 220, 220)
    private val white = Color.rgb(239, 244, 255)
    private val muted = Color.rgb(151, 164, 187)
    private val executor = Executors.newFixedThreadPool(32)
    private lateinit var output: TextView
    private lateinit var targetInput: EditText
    private lateinit var portsInput: EditText
    private lateinit var scanButton: Button
    private lateinit var progress: ProgressBar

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
            setPadding(dp(20), dp(18), dp(20), dp(16))
        }
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scroll.addView(content)

        content.addView(TextView(this).apply {
            text = "NETPHANTOM"
            textSize = 25f
            setTextColor(white)
            typeface = Typeface.create("sans-serif-black", Typeface.BOLD)
        })
        content.addView(label("NETWORK RECONNAISSANCE  •  v0.1.0", cyan, 11f))
        content.addView(space(18))
        content.addView(TextView(this).apply {
            text = "Local Network Scanner"
            textSize = 22f
            setTextColor(white)
            typeface = Typeface.DEFAULT_BOLD
        })
        content.addView(label("اسکن محدود شبکه و بررسی پورت‌های TCP دستگاه‌های مجاز", muted, 13f))
        content.addView(space(16))
        content.addView(TextView(this).apply {
            text = "فقط شبکه‌ها و دستگاه‌هایی را اسکن کنید که مالک آن‌ها هستید یا مجوز بررسی‌شان را دارید. اسکن در این نسخه محدود و با نرخ کنترل‌شده انجام می‌شود."
            textSize = 12f
            setTextColor(Color.rgb(255, 210, 135))
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(Color.rgb(49, 39, 31))
        })
        content.addView(space(18))
        content.addView(label("TARGET IPv4 / CIDR", muted, 11f))
        targetInput = EditText(this).apply {
            setSingleLine(true)
            hint = "مثال: 192.168.1.10 یا 192.168.1.0/24"
            setHintTextColor(muted)
            setTextColor(white)
            textSize = 14f
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(panel)
            setText("192.168.1.1")
        }
        content.addView(targetInput, matchWrap())
        content.addView(space(12))
        content.addView(label("TCP PORTS (comma separated)", muted, 11f))
        portsInput = EditText(this).apply {
            setSingleLine(true)
            hint = "22,80,443,445,554,8080"
            setHintTextColor(muted)
            setTextColor(white)
            textSize = 14f
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(panel)
            setText("22,80,443,445,554,8080")
        }
        content.addView(portsInput, matchWrap())
        content.addView(space(14))
        scanButton = Button(this).apply {
            text = "START AUTHORIZED SCAN"
            setTextColor(Color.WHITE)
            setBackgroundColor(purple)
            isAllCaps = false
            textSize = 14f
            setOnClickListener { startScan() }
        }
        content.addView(scanButton, matchWrap())
        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            visibility = View.GONE
            progressTintList = android.content.res.ColorStateList.valueOf(cyan)
        }
        content.addView(progress, matchWrap())
        content.addView(space(16))
        content.addView(TextView(this).apply {
            text = "SCAN RESULTS"
            textSize = 13f
            setTextColor(cyan)
            typeface = Typeface.DEFAULT_BOLD
        })
        output = TextView(this).apply {
            text = "آماده اسکن. یک IP یا محدوده کوچک شبکه وارد کنید."
            textSize = 13f
            setTextColor(white)
            setPadding(dp(14), dp(14), dp(14), dp(14))
            setBackgroundColor(panel)
            typeface = Typeface.MONOSPACE
        }
        content.addView(output, LinearLayout.LayoutParams(-1, dp(260)))
        content.addView(space(12))
        content.addView(label("نتیجه بسته بودن پورت یا عدم پاسخ، اثبات قطعی وضعیت دستگاه نیست؛ فایروال و محدودیت‌های شبکه می‌توانند پاسخ را مسدود کنند.", muted, 11f))
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }

    private fun startScan() {
        val target = targetInput.text.toString().trim()
        val ports = parsePorts(portsInput.text.toString())
        if (ports.isEmpty()) {
            output.text = "خطا: حداقل یک پورت معتبر بین 1 تا 65535 وارد کنید."
            return
        }
        val hosts = parseTargets(target)
        if (hosts == null) {
            output.text = "خطا: فقط IPv4 خصوصی شبکه محلی و محدوده /24 تا /32 پشتیبانی می‌شود."
            return
        }
        scanButton.isEnabled = false
        progress.visibility = View.VISIBLE
        progress.isIndeterminate = true
        output.text = "در حال بررسی ${hosts.size} هدف و ${ports.size} پورت…\n"
        val results = StringBuilder()
        val completed = AtomicInteger(0)
        val total = hosts.size * ports.size
        val lock = Any()
        for (host in hosts) {
            for (port in ports) {
                executor.execute {
                    val open = isPortOpen(host, port)
                    if (open) synchronized(lock) { results.append("$host:$port  OPEN\n") }
                    if (completed.incrementAndGet() == total) runOnUiThread {
                        val found = synchronized(lock) { results.toString() }
                        output.text = if (found.isBlank()) {
                            "اسکن تمام شد. پورتی از فهرست انتخابی پاسخ نداد.\nاین نتیجه به معنی امن یا خاموش بودن قطعی دستگاه نیست."
                        } else {
                            "اسکن تمام شد. پورت‌های پاسخ‌گو:\n\n$found"
                        }
                        progress.visibility = View.GONE
                        scanButton.isEnabled = true
                    }
                }
            }
        }
    }

    private fun isPortOpen(host: String, port: Int): Boolean = try {
        Socket().use { it.connect(InetSocketAddress(host, port), 450) }
        true
    } catch (_: Exception) { false }

    private fun parsePorts(raw: String): List<Int> =
        raw.split(",").mapNotNull { it.trim().toIntOrNull() }
            .filter { it in 1..65535 }.distinct().take(32)

    private fun parseTargets(raw: String): List<String>? {
        val parts = raw.split("/")
        if (parts.size > 2) return null
        val octets = parts[0].split(".").mapNotNull { it.toIntOrNull() }
        if (octets.size != 4 || octets.any { it !in 0..255 }) return null
        val base = octets[0] * 16777216L + octets[1] * 65536L + octets[2] * 256L + octets[3]
        val a = octets[0]; val b = octets[1]
        val isPrivate = a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168)
        if (!isPrivate) return null
        val prefix = if (parts.size == 2) parts[1].toIntOrNull() ?: return null else 32
        if (prefix !in 24..32) return null
        val hostBits = 32 - prefix
        val count = 1 shl hostBits
        val mask = (0xFFFFFFFFL shl hostBits) and 0xFFFFFFFFL
        val network = base and mask
        return (0 until count).map { offset ->
            val value = network + offset
            "${(value shr 24) and 255}.${(value shr 16) and 255}.${(value shr 8) and 255}.${value and 255}"
        }.filterIndexed { index, ip ->
            if (prefix <= 30) index != 0 && index != count - 1 else true
        }
    }

    private fun label(text: String, color: Int, size: Float) = TextView(this).apply {
        this.text = text
        setTextColor(color)
        textSize = size
    }
    private fun space(height: Int) = View(this).apply { layoutParams = LinearLayout.LayoutParams(1, dp(height)) }
    private fun matchWrap() = LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(2) }
    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }
}
