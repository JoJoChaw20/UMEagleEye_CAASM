package com.umeagleeye.mobile

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.text.InputType
import android.text.format.DateUtils
import android.text.format.Formatter
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import java.net.URL
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.Locale

/** The app's one screen: connect with a code from the dashboard, then whether it is reporting, what it
 *  reads on this phone (the same facts the inventory sends), how often it reports, and what it sends.
 *  Drawn in code (no AndroidX): cards and buttons in the dashboard's colours, light or dark as the
 *  phone is. The work itself runs in AgentJobService every 15 minutes. */
class MainActivity : Activity() {
    private lateinit var c: Palette
    private lateinit var content: LinearLayout
    private lateinit var codeBox: EditText
    private lateinit var phoneCard: LinearLayout
    private var busy: String? = null              // "Connecting…" or "Checking…" while a round runs
    private var connectError: String? = null
    private var facts: PhoneFacts? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val night = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
        c = Palette(night)
        codeBox = EditText(this).apply {
            hint = "EE1… or EE2…"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            minLines = 3
            maxLines = 6
            gravity = Gravity.TOP or Gravity.START
            typeface = Typeface.MONOSPACE
            textSize = 13f
            setTextColor(c.text)
            setHintTextColor(c.muted)
            background = rounded(c.field, dp(12), c.line)
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        phoneCard = card()
        content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(12), dp(16), dp(24)) }
        val scroll = ScrollView(this).apply { setBackgroundColor(c.bg); isFillViewport = true; addView(content) }
        setContentView(scroll)
        edgeToEdge(scroll, night)
    }

    override fun onResume() {
        super.onResume()
        AgentJobService.ensureScheduled(this)
        render()
        loadFacts()
        checkOnOpen()
        handler.postDelayed(onScreenPoll, ON_SCREEN_POLL_MS)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(onScreenPoll)
    }

    /** While the app is on screen it checks in every 30 seconds, as the computers' agents do, so a job
     *  sent from the dashboard meanwhile is picked up at once; it stops when the app leaves the screen. */
    private val handler = Handler(Looper.getMainLooper())
    private val onScreenPoll = object : Runnable {
        override fun run() {
            quietCheck()
            handler.postDelayed(this, ON_SCREEN_POLL_MS)
        }
    }
    private var quietRunning = false
    private var lastCheckText: TextView? = null

    private fun lastCheckLine(store: Store) = "Last successful check: ${ago(store.lastHeartbeatAt)}"

    /** A round without the busy button; the screen is redrawn only when something it shows changed. */
    private fun quietCheck() {
        val store = Store(this)
        if (!store.connected || busy != null || quietRunning) return
        quietRunning = true
        val before = shown(store)
        Thread {
            runCatching { Agent.runOnce(applicationContext) }
            runOnUiThread {
                quietRunning = false
                if (isDestroyed || busy != null) return@runOnUiThread
                val after = Store(this)
                if (shown(after) != before) render() else lastCheckText?.text = lastCheckLine(after)
            }
        }.start()
    }

    private fun shown(store: Store) = listOf(store.connected, store.lastHeartbeatOk, store.lastInventoryAt, store.lastMessage,
        store.inventoryOn, store.inventoryInterval, store.sendApps)

    /** Opening the app checks in, so a job from the dashboard ("Collect inventory") is picked up at
     *  once instead of at the next 15-minute check; not when it checked in, or tried, in the last minute. */
    private fun checkOnOpen() {
        val store = Store(this)
        val now = System.currentTimeMillis()
        if (!store.connected || busy != null) return
        if (now - store.lastHeartbeatAt < DateUtils.MINUTE_IN_MILLIS || now - lastOpenCheckAt < DateUtils.MINUTE_IN_MILLIS) return
        lastOpenCheckAt = now
        runCheck(forceInventory = false)
    }

    /** Android 15 draws apps under the status and navigation bars: pad the screen by them (and by the
     *  keyboard) on Android 11+, where the insets API is; older Android keeps the bars apart itself. */
    @Suppress("DEPRECATION")
    private fun edgeToEdge(root: View, night: Boolean) {
        if (Build.VERSION.SDK_INT < 30) {
            if (night) window.navigationBarColor = c.bg      // light buttons on a light bar cannot be read before Android 8.1
            return
        }
        window.setDecorFitsSystemWindows(false)
        window.statusBarColor = Color.TRANSPARENT
        window.navigationBarColor = c.bg
        val lightBars = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        window.insetsController?.setSystemBarsAppearance(if (night) 0 else lightBars, lightBars)
        root.setOnApplyWindowInsetsListener { v, insets ->
            val i = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
            v.setPadding(i.left, i.top, i.right, i.bottom)
            WindowInsets.CONSUMED
        }
    }

    // ── The screen ──

    private fun render() {
        val store = Store(this)
        content.removeAllViews()
        (codeBox.parent as? ViewGroup)?.removeView(codeBox)
        (phoneCard.parent as? ViewGroup)?.removeView(phoneCard)
        content.addView(header())
        if (store.connected) {
            content.addView(statusCard(store))
            if (!unrestricted()) content.addView(batteryCard())
        } else {
            content.addView(connectCard())
        }
        content.addView(sectionTitle("This phone"))
        content.addView(phoneCard)
        fillPhoneCard()
        if (store.connected) {
            content.addView(sectionTitle("Reporting"))
            content.addView(reportingCard(store))
        }
        content.addView(sectionTitle("What it sends"))
        content.addView(sendsCard())
        content.addView(footer(store.connected))
    }

    private fun header(): View = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(dp(4), dp(8), dp(4), dp(12))
        addView(ImageView(context).apply {
            setImageResource(R.drawable.eagleeye_mark)              // the EagleEye emblem, as on the dashboard
            scaleType = ImageView.ScaleType.FIT_CENTER
            contentDescription = "UMEagleEye"
        }, LinearLayout.LayoutParams(dp(44), dp(48)))
        addView(LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), 0, 0, 0)
            addView(text("EagleEye Agent", 22f, c.text, medium = true))
            addView(text("Reports this phone's security settings to your organisation's UMEagleEye dashboard", 13f, c.muted))
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
    }

    private fun statusCard(store: Store): View {
        val host = runCatching { URL(store.apiUrl).host }.getOrDefault(store.apiUrl ?: "")
        val ok = store.lastHeartbeatOk
        return card().apply {
            addView(titleWithDot(if (ok) "Connected" else "Last check failed", if (ok) c.good else c.warn))
            addView(text("Reporting to $host", 14f, c.muted).apply { setPadding(0, dp(6), 0, 0) })
            addView(text(lastCheckLine(store), 14f, c.muted).also { lastCheckText = it })
            store.lastMessage?.takeIf { it !in QUIET_MESSAGES }?.let {
                addView(text(it, 14f, if (ok) c.muted else c.warn).apply { setPadding(0, dp(8), 0, 0) })
            }
            addView(primaryButton(busy ?: "Check now", busy == null) { checkNow() }, buttonParams(top = 16))
        }
    }

    private fun batteryCard(): View = card(tint = c.warn).apply {
        addView(text("Checks may wait while the phone sleeps", 15f, c.text, medium = true))
        addView(text("Android is saving battery on this app, so its 15-minute check can be held back while the screen is off.",
            14f, c.muted).apply { setPadding(0, dp(4), 0, 0) })
        addView(secondaryButton("Allow background checks") { askBatteryExemption() }, buttonParams(top = 12))
    }

    private fun connectCard(): View = card().apply {
        addView(titleWithDot("Not connected", c.muted))
        addView(text(
            "1. On the dashboard: Agents > Install > Android > Register agent, or ask your administrator for an install code for phones.\n" +
                "2. Copy the code (it starts with EE1. or EE2.) and paste it here.",
            14f, c.muted).apply { setPadding(0, dp(8), 0, dp(12)); setLineSpacing(dp(3).toFloat(), 1f) })
        addView(codeBox, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        connectError?.let { addView(text(it, 14f, c.bad).apply { setPadding(0, dp(8), 0, 0) }) }
        addView(LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(secondaryButton("Paste") { paste() }, LinearLayout.LayoutParams(0, dp(48), 1f).apply { marginEnd = dp(8) })
            addView(primaryButton(busy ?: "Connect", busy == null) { connect() }, LinearLayout.LayoutParams(0, dp(48), 2f))
        }, buttonParams(top = 12))
    }

    /** What the app reads on this phone now: the inventory it sends, so it shows what the dashboard gets. */
    private fun fillPhoneCard() {
        phoneCard.removeAllViews()
        val f = facts ?: run {
            phoneCard.addView(text("Reading this phone's settings…", 14f, c.muted))
            return
        }
        phoneCard.addView(text(f.name, 16f, c.text, medium = true))
        phoneCard.addView(text(f.model, 13f, c.muted).apply { setPadding(0, dp(2), 0, 0) })
        if (f.size.isNotBlank()) phoneCard.addView(text(f.size, 13f, c.muted))
        f.rows.forEach { row ->
            phoneCard.addView(divider(top = 10))
            phoneCard.addView(factRow(row))
        }
        phoneCard.addView(text("Read on this phone just now. The dashboard scores them from the inventory the app sends.",
            12f, c.muted).apply { setPadding(0, dp(10), 0, 0) })
    }

    private fun reportingCard(store: Store): View = card().apply {
        val rows = listOf(
            "Last inventory" to if (store.inventoryOn) ago(store.lastInventoryAt) else "Switched off by your administrator",
            "Inventory" to if (store.inventoryOn) "Every ${duration(store.inventoryInterval)}" else "Off",
            "Installed apps" to if (store.sendApps) "Sent" else "Not sent",
            "Background check" to if (AgentJobService.isScheduled(this@MainActivity)) "Every 15 minutes" else "Not scheduled",
            "Last background check" to ago(store.lastBackgroundAt),
            "Battery" to if (unrestricted()) "Unrestricted" else "Optimised",
            "Agent" to "${store.agentId?.take(8) ?: ""}…",
        )
        rows.forEachIndexed { i, (label, value) ->
            if (i > 0) addView(divider(top = 0))
            addView(pair(label, value))
        }
    }

    private fun sendsCard(): View = card().apply {
        addView(text("Sent", 14f, c.text, medium = true))
        addView(bullets(listOf(
            "The phone's name, maker and model, processor, memory and storage size",
            "Android version, build and security patch level",
            "Screen lock, storage encryption, signs of root, USB debugging and developer options",
            "Its address on the Wi-Fi it is on (not on mobile data)",
            "Installed apps and their versions, only if your administrator turns that on",
        )))
        addView(text("Never sent", 14f, c.text, medium = true).apply { setPadding(0, dp(12), 0, 0) })
        addView(bullets(listOf("Your accounts, messages, contacts, photos or files", "Your location or browsing")))
        addView(text("The app does not scan or listen to the network.", 13f, c.muted).apply { setPadding(0, dp(10), 0, 0) })
    }

    private fun footer(connected: Boolean): View = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER_HORIZONTAL
        setPadding(0, dp(4), 0, 0)
        if (connected) addView(textButton("Disconnect this phone", c.bad) { confirmDisconnect() }, buttonParams(top = 0))
        addView(text("EagleEye Agent ${Agent.VERSION}", 12f, c.muted).apply { gravity = Gravity.CENTER; setPadding(0, dp(8), 0, 0) })
    }

    // ── Actions ──

    private fun loadFacts() {
        Thread {
            val read = runCatching { PhoneFacts.read(applicationContext) }.getOrNull()
            runOnUiThread {
                if (!isDestroyed) {
                    facts = read
                    fillPhoneCard()                  // only this card, so typing in the code box is not interrupted
                }
            }
        }.start()
    }

    private fun connect() {
        val code = codeBox.text.toString()
        busy = "Connecting…"
        connectError = null
        render()
        Thread {
            val error = try {
                Agent.connect(applicationContext, code)
                AgentJobService.schedule(applicationContext)
                null
            } catch (e: CodeError) {
                Store(applicationContext).let { if (!it.connected) it.forget() }
                e.message ?: "The code could not be used."
            } catch (e: Exception) {
                "Could not connect: ${e.javaClass.simpleName} ${e.message ?: ""}"
            }
            runOnUiThread { roundDone(error) }
        }.start()
    }

    private fun checkNow() = runCheck(forceInventory = true)

    private fun runCheck(forceInventory: Boolean) {
        busy = "Checking…"
        render()
        Thread {
            runCatching { Agent.runOnce(applicationContext, forceInventory) }
                .onFailure { Store(applicationContext).lastMessage = "Check failed: ${it.javaClass.simpleName} ${it.message ?: ""}" }
            runOnUiThread { roundDone(null) }
        }.start()
    }

    private fun roundDone(error: String?) {
        if (isDestroyed) return
        busy = null
        val connected = Store(this).connected
        connectError = if (connected) null else error
        if (connected) codeBox.setText("")
        render()
        loadFacts()
    }

    private fun paste() {
        val clip = getSystemService(ClipboardManager::class.java)?.primaryClip
        val value = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString()
        if (value.isNullOrBlank()) {
            connectError = "Nothing to paste. Copy the code from the dashboard first."
        } else {
            codeBox.setText(value.trim())
            connectError = null
        }
        render()
    }

    private fun confirmDisconnect() {
        AlertDialog.Builder(this)
            .setTitle("Disconnect this phone?")
            .setMessage("It stops reporting to your organisation's dashboard. To connect it again, paste a code from the dashboard.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Disconnect") { _, _ ->
                Agent.disconnect(this)
                codeBox.setText("")
                render()
            }
            .show()
    }

    /** Whether Android lets the 15-minute check run while the phone sleeps (battery optimisation off). */
    private fun unrestricted(): Boolean =
        getSystemService(PowerManager::class.java)?.isIgnoringBatteryOptimizations(packageName) == true

    /** Android's own prompt: "Let app always run in background?" (Settings as a fallback). */
    private fun askBatteryExemption() {
        val ask = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName"))
        runCatching { startActivity(ask) }.onFailure {
            runCatching { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
        }
    }

    // ── Building blocks ──

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    private fun ago(ms: Long): String {
        if (ms <= 0) return "Not yet"
        val now = System.currentTimeMillis()
        if (now - ms < DateUtils.MINUTE_IN_MILLIS) return "Just now"
        return DateUtils.getRelativeTimeSpanString(ms, now, DateUtils.MINUTE_IN_MILLIS).toString()
    }

    private fun duration(seconds: Long): String = when {
        seconds >= 3600 -> (seconds / 3600).let { "$it hour${if (it == 1L) "" else "s"}" }
        else -> (seconds / 60).coerceAtLeast(1).let { "$it minute${if (it == 1L) "" else "s"}" }
    }

    private fun text(value: String, size: Float, colour: Int, medium: Boolean = false) = TextView(this).apply {
        text = value
        textSize = size
        setTextColor(colour)
        if (medium) typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
    }

    private fun sectionTitle(label: String) = text(label.uppercase(Locale.ROOT), 12f, c.muted, medium = true).apply {
        letterSpacing = 0.08f
        setPadding(dp(4), dp(12), 0, dp(8))
    }

    private fun card(tint: Int? = null) = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(16), dp(16), dp(16), dp(16))
        background = rounded(if (tint == null) c.card else mix(c.card, tint, 0.12f), dp(16), if (tint == null) c.line else withAlpha(tint, 0x66))
        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            .apply { bottomMargin = dp(12) }
    }

    private fun titleWithDot(label: String, colour: Int) = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        addView(View(context).apply { background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(colour) } },
            LinearLayout.LayoutParams(dp(10), dp(10)))
        addView(text(label, 18f, c.text, medium = true).apply { setPadding(dp(10), 0, 0, 0) })
    }

    private fun factRow(f: Fact): View = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, dp(10), 0, 0)
        val colour = when (f.state) {
            Check.GOOD -> c.good
            Check.WARN -> c.warn
            Check.BAD -> c.bad
            Check.INFO -> c.primary
            Check.UNKNOWN -> c.muted
        }
        addView(TextView(context).apply {
            text = when (f.state) { Check.GOOD -> "✓"; Check.WARN -> "!"; Check.BAD -> "✕"; Check.INFO -> "i"; Check.UNKNOWN -> "?" }
            gravity = Gravity.CENTER
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(colour)
            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(withAlpha(colour, 0x26)) }
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }, LinearLayout.LayoutParams(dp(28), dp(28)))
        addView(LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), 0, dp(8), 0)
            addView(text(f.label, 15f, c.text))
            f.detail?.let { addView(text(it, 13f, c.muted)) }
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        addView(text(f.value, 14f, if (f.state == Check.INFO || f.state == Check.UNKNOWN) c.muted else colour, medium = true))
    }

    private fun pair(label: String, value: String) = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        setPadding(0, dp(10), 0, dp(10))
        addView(text(label, 14f, c.muted), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        addView(text(value, 14f, c.text).apply { gravity = Gravity.END },
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.2f))
    }

    private fun bullets(lines: List<String>) = text(lines.joinToString("\n") { "•  $it" }, 14f, c.muted).apply {
        setPadding(0, dp(6), 0, 0)
        setLineSpacing(dp(4).toFloat(), 1f)
    }

    private fun divider(top: Int) = View(this).apply {
        setBackgroundColor(c.line)
        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 1)      // a hairline
            .apply { topMargin = dp(top) }
    }

    private fun buttonParams(top: Int) =
        LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(48)).apply { topMargin = dp(top) }

    private fun primaryButton(label: String, enabled: Boolean = true, onClick: () -> Unit) =
        button(label, Color.WHITE, rounded(c.primary, dp(12)), enabled, onClick)

    private fun secondaryButton(label: String, onClick: () -> Unit) =
        button(label, c.primary, rounded(c.card, dp(12), c.line), true, onClick)

    private fun textButton(label: String, colour: Int, onClick: () -> Unit) =
        button(label, colour, rounded(Color.TRANSPARENT, dp(12)), true, onClick)

    private fun button(label: String, colour: Int, shape: GradientDrawable, enabled: Boolean, onClick: () -> Unit) = Button(this).apply {
        text = label
        isAllCaps = false
        textSize = 15f
        typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        setTextColor(colour)
        stateListAnimator = null
        background = RippleDrawable(ColorStateList.valueOf(withAlpha(colour, 0x33)), shape, rounded(Color.WHITE, dp(12)))
        setPadding(dp(16), 0, dp(16), 0)
        isEnabled = enabled
        alpha = if (enabled) 1f else 0.6f
        setOnClickListener { onClick() }
    }

    private fun rounded(fill: Int, radius: Int, stroke: Int? = null) = GradientDrawable().apply {
        setColor(fill)
        cornerRadius = radius.toFloat()
        if (stroke != null) setStroke(dp(1), stroke)
    }

    companion object {
        /** When opening the app last checked in (kept while the process lives, across screen rotations). */
        private var lastOpenCheckAt = 0L
        private const val ON_SCREEN_POLL_MS = 30_000L

        /** Round results not worth repeating under "Connected". */
        private val QUIET_MESSAGES = setOf("Connected", "Connected; inventory sent", "Not connected")

        private fun withAlpha(colour: Int, alpha: Int) = (colour and 0x00FFFFFF) or (alpha shl 24)

        private fun mix(a: Int, b: Int, t: Float): Int {
            fun ch(shift: Int) = (((a shr shift) and 0xFF) * (1 - t) + ((b shr shift) and 0xFF) * t).toInt() shl shift
            return (0xFF shl 24) or ch(16) or ch(8) or ch(0)
        }
    }
}

/** The dashboard's colours (Tailwind slate and blue), light or dark. */
private class Palette(night: Boolean) {
    val bg = if (night) 0xFF0B1220.toInt() else 0xFFF3F5F9.toInt()
    val card = if (night) 0xFF131C2E.toInt() else 0xFFFFFFFF.toInt()
    val field = if (night) 0xFF0E1626.toInt() else 0xFFF8FAFC.toInt()
    val line = if (night) 0xFF243049.toInt() else 0xFFE2E8F0.toInt()
    val text = if (night) 0xFFE5E9F0.toInt() else 0xFF0F172A.toInt()
    val muted = if (night) 0xFF94A3B8.toInt() else 0xFF64748B.toInt()
    val primary = if (night) 0xFF3B82F6.toInt() else 0xFF1D4ED8.toInt()
    val good = if (night) 0xFF4ADE80.toInt() else 0xFF15803D.toInt()
    val warn = if (night) 0xFFFBBF24.toInt() else 0xFFB45309.toInt()
    val bad = if (night) 0xFFF87171.toInt() else 0xFFB91C1C.toInt()
}

private data class Fact(val label: String, val value: String, val state: Check, val detail: String? = null)

/** This phone's facts for the screen, taken from the same inventory the app sends (without the apps). */
private class PhoneFacts(val name: String, val model: String, val size: String, val rows: List<Fact>) {
    companion object {
        fun read(context: Context): PhoneFacts {
            val inv = Inventory.collect(context, includeApps = false)
            val id = inv.optJSONObject("identity") ?: JSONObject()
            val hw = inv.optJSONObject("hardware") ?: JSONObject()
            val os = inv.optJSONObject("os") ?: JSONObject()
            val s = inv.optJSONObject("security") ?: JSONObject()
            val p = inv.optJSONObject("patches") ?: JSONObject()
            val rows = mutableListOf<Fact>()

            val lock = flag(s, "screen_lock")
            rows += Fact("Screen lock", onOff(lock), judge(lock, good = true), if (lock == false) "Anyone holding the phone can open it" else null)

            val enc = s.optJSONArray("disk_encryption")?.optJSONObject(0)?.optString("protection")
            rows += Fact("Storage encryption", when (enc) { "on" -> "On"; "off" -> "Off"; else -> "Unknown" },
                when (enc) { "on" -> Check.GOOD; "off" -> Check.BAD; else -> Check.UNKNOWN })

            val days = if (p.isNull("days_since_last_patch")) null else p.optLong("days_since_last_patch")
            val patchState = Rules.patchState(days)
            val level = runCatching {
                LocalDate.parse(Build.VERSION.SECURITY_PATCH).format(DateTimeFormatter.ofPattern("d MMM yyyy", Locale.getDefault()))
            }.getOrNull()
            rows += Fact("Security patch", if (days == null) "Unknown" else "$days day${if (days == 1L) "" else "s"} old", patchState,
                listOfNotNull(level?.let { "Patch level $it" },
                    if (patchState == Check.WARN || patchState == Check.BAD) "Look for a system update in Settings" else null)
                    .joinToString(". ").ifBlank { null })

            val rooted = flag(s, "rooted")
            val signals = s.optJSONArray("root_signals")?.let { a -> (0 until a.length()).map { a.optString(it) } } ?: emptyList()
            rows += Fact("Rooted", when (rooted) { true -> "Yes"; false -> "No"; null -> "Unknown" }, judge(rooted, good = false),
                if (rooted == true) signals.joinToString(", ").ifBlank { null } else null)

            val usb = flag(s, "usb_debugging")
            rows += Fact("USB debugging", onOff(usb), if (usb == true) Check.WARN else judge(usb, good = false),
                if (usb == true) "A computer it is plugged into can control it" else null)

            rows += Fact("Developer options", onOff(flag(s, "developer_options")), Check.INFO, "Sent, not scored")

            val network = inv.optJSONObject("network") ?: JSONObject()
            val ip = if (network.isNull("primary_ip")) null else network.optString("primary_ip").ifBlank { null }
            rows += Fact("Wi-Fi address", ip ?: "Not sent", Check.INFO, if (ip == null) "Only sent on Wi-Fi, never on mobile data" else null)

            val memory = if (hw.isNull("memory_bytes")) 0L else hw.optLong("memory_bytes")
            val storage = hw.optJSONArray("disks")?.optJSONObject(0)?.optLong("size_bytes") ?: 0L
            val size = listOfNotNull(
                memory.takeIf { it > 0 }?.let { "${Formatter.formatShortFileSize(context, it)} memory" },
                storage.takeIf { it > 0 }?.let { "${Formatter.formatShortFileSize(context, it)} storage" },
            ).joinToString(" · ")
            val model = listOf("${hw.optString("manufacturer")} ${hw.optString("model")}".trim(), os.optString("name"))
                .filter { it.isNotBlank() }.joinToString(" · ")
            return PhoneFacts(id.optString("hostname").ifBlank { "This phone" }, model, size, rows)
        }

        private fun flag(o: JSONObject, key: String): Boolean? = if (!o.has(key) || o.isNull(key)) null else o.optBoolean(key)

        private fun onOff(v: Boolean?) = when (v) { true -> "On"; false -> "Off"; null -> "Unknown" }

        /** GOOD when the setting is what it should be, BAD when not, UNKNOWN when it could not be read. */
        private fun judge(v: Boolean?, good: Boolean) = when (v) { null -> Check.UNKNOWN; good -> Check.GOOD; else -> Check.BAD }
    }
}
