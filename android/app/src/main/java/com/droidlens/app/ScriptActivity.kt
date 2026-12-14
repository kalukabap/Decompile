package com.droidlens.app

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.view.Gravity
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity

class ScriptActivity : AppCompatActivity() {

    private lateinit var editor: EditText
    private lateinit var outputView: TextView

    private val openPyLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@registerForActivityResult
        try {
            val text = contentResolver.openInputStream(uri)?.bufferedReader()?.readText() ?: ""
            editor.setText(text)
        } catch (e: Exception) {
            outputView.text = "Failed to open script: ${e.message}"
        }
    }

    private val savePyLauncher = registerForActivityResult(ActivityResultContracts.CreateDocument("text/x-python")) { uri: Uri? ->
        uri ?: return@registerForActivityResult
        try {
            contentResolver.openOutputStream(uri)?.bufferedWriter()?.use {
                it.write(editor.text.toString())
            }
            Toast.makeText(this, "Saved script.", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            outputView.text = "Failed to save script: ${e.message}"
        }
    }

    private val saveOutLauncher = registerForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri: Uri? ->
        uri ?: return@registerForActivityResult
        try {
            contentResolver.openOutputStream(uri)?.bufferedWriter()?.use {
                it.write(outputView.text.toString())
            }
            Toast.makeText(this, "Saved output .txt", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            Toast.makeText(this, "Save failed: ${e.message}", Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ProjectStore.loadUiPrefs(this)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xFF121417.toInt())
        }

        val topScroll = HorizontalScrollView(this).apply {
            setBackgroundColor(0xFF1D2025.toInt())
            isHorizontalScrollBarEnabled = false
        }
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(12, 14, 12, 14)
            gravity = Gravity.CENTER_VERTICAL
        }

        fun makeActionBtn(label: String, color: Int = 0xFFE6E8EC.toInt(), onClick: () -> Unit): TextView {
            return TextView(this).apply {
                text = label
                setTextColor(color)
                textSize = 14f
                typeface = Typeface.MONOSPACE
                setPadding(20, 10, 20, 10)
                setOnClickListener { onClick() }
            }
        }

        topBar.addView(makeActionBtn("< Back") { finish() })
        topBar.addView(makeActionBtn("▶ Run", 0xFF2997FF.toInt()) { runScript() })
        topBar.addView(makeActionBtn("Scripts (8)", 0xFFE5C07B.toInt()) { showExamples() })
        topBar.addView(makeActionBtn("Open .py") { openPyLauncher.launch(arrayOf("*/*")) })
        topBar.addView(makeActionBtn("Save .py") { savePyLauncher.launch("analysis.py") })
        topScroll.addView(topBar)
        root.addView(topScroll)

        editor = EditText(this).apply {
            setText(ScriptEngine.DEFAULT_SCRIPT)
            setTextColor(0xFFE6E8EC.toInt())
            setBackgroundColor(0xFF121417.toInt())
            typeface = Typeface.MONOSPACE
            textSize = ProjectStore.codeFontSizeSp
            gravity = Gravity.TOP or Gravity.START
            setPadding(24, 20, 24, 20)
            isSingleLine = false
            setHorizontallyScrolling(true)
        }
        val editorScroll = ScrollView(this).apply {
            addView(editor)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1.15f
            )
        }
        root.addView(editorScroll)

        // Output header with Copy / Save .txt / To Notes buttons
        val outHeaderRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(0xFF252930.toInt())
            setPadding(20, 8, 12, 8)
            gravity = Gravity.CENTER_VERTICAL
        }
        val outTitle = TextView(this).apply {
            text = "Output"
            setTextColor(0xFF9EA5B1.toInt())
            typeface = Typeface.MONOSPACE
            textSize = 13f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val copyBtn = makeActionBtn("Copy", 0xFF56B6C2.toInt()) { copyOutput() }
        val saveOutBtn = makeActionBtn("Save .txt", 0xFF98C379.toInt()) {
            if (outputView.text.isNullOrBlank()) {
                Toast.makeText(this, "Run a script first", Toast.LENGTH_SHORT).show()
            } else {
                saveOutLauncher.launch("script_output.txt")
            }
        }
        val toNotesBtn = makeActionBtn("+ Notes", 0xFFE5C07B.toInt()) { appendOutputToNotes() }

        outHeaderRow.addView(outTitle)
        outHeaderRow.addView(copyBtn)
        outHeaderRow.addView(saveOutBtn)
        outHeaderRow.addView(toNotesBtn)
        root.addView(outHeaderRow)

        outputView = TextView(this).apply {
            text = ""
            setTextColor(0xFFDADEE5.toInt())
            setBackgroundColor(0xFF15181C.toInt())
            typeface = Typeface.MONOSPACE
            textSize = maxOf(11.5f, ProjectStore.codeFontSizeSp - 0.5f)
            setPadding(24, 18, 24, 18)
            setTextIsSelectable(true)
        }
        val outScroll = ScrollView(this).apply {
            addView(outputView)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1.0f
            )
        }
        root.addView(outScroll)

        setContentView(root)
    }

    private fun runScript() {
        val code = editor.text.toString()
        outputView.text = "Running script..."
        val snapshot = ProjectStore.acquireActiveBinary()
        try {
            Thread {
                val result = try {
                    ScriptEngine.run(
                        script = code,
                        bin = snapshot?.first,
                        renames = ProjectStore.renames,
                        comments = ProjectStore.comments,
                        bookmarks = ProjectStore.bookmarks
                    )
                } catch (failure: Exception) {
                    "Script failed: ${failure.message}"
                } finally {
                    snapshot?.second?.close()
                }
                if (ProjectStore.activeBinary === snapshot?.first) ProjectStore.saveAnnotationsForActive(this)
                runOnUiThread {
                    if (!isDestroyed) outputView.text = result
                }
            }.start()
        } catch (failure: Throwable) {
            snapshot?.second?.close()
            throw failure
        }
    }

    private fun copyOutput() {
        val txt = outputView.text?.toString().orEmpty()
        if (txt.isBlank()) {
            Toast.makeText(this, "No output to copy", Toast.LENGTH_SHORT).show()
            return
        }
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("DroidLens Script Output", txt))
        Toast.makeText(this, "Copied output to clipboard", Toast.LENGTH_SHORT).show()
    }

    private fun appendOutputToNotes() {
        val txt = outputView.text?.toString().orEmpty()
        if (txt.isBlank()) {
            Toast.makeText(this, "No output to save", Toast.LENGTH_SHORT).show()
            return
        }
        ProjectStore.notesText = if (ProjectStore.notesText.isBlank()) {
            txt
        } else {
            "${ProjectStore.notesText}\n\n--- Script Output ---\n$txt"
        }
        ProjectStore.saveAnnotationsForActive(this)
        Toast.makeText(this, "Appended output to Notes tab", Toast.LENGTH_SHORT).show()
    }

    private fun showExamples() {
        val names = ScriptEngine.EXAMPLE_SCRIPTS.keys.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Built-In Analysis Scripts")
            .setItems(names) { _, idx ->
                editor.setText(ScriptEngine.EXAMPLE_SCRIPTS[names[idx]] ?: "")
            }
            .show()
    }
}
