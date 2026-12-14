package com.droidlens.app

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

/**
 * Crash-safe SQLite Write-Ahead Logging (WAL) project database (`droidlens_projects.db`).
 * Stores per-binary renames, comments, bookmarks, analyst notes, and byte-patch records
 * atomically in transactions (replacing fragile flat JSON rewrites).
 */
class ProjectDatabase private constructor(context: Context) :
    SQLiteOpenHelper(context.applicationContext, DB_NAME, null, DB_VERSION) {

    init {
        setWriteAheadLoggingEnabled(true)
    }

    override fun onConfigure(db: SQLiteDatabase) {
        super.onConfigure(db)
        db.enableWriteAheadLogging()
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS annotations (
                sha256 TEXT NOT NULL,
                kind TEXT NOT NULL,
                addr INTEGER NOT NULL,
                value TEXT NOT NULL,
                PRIMARY KEY (sha256, kind, addr)
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS notes (
                sha256 TEXT PRIMARY KEY,
                body TEXT NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS patches (
                sha256 TEXT NOT NULL,
                seq INTEGER NOT NULL,
                file_offset INTEGER NOT NULL,
                vaddr INTEGER NOT NULL,
                old_hex TEXT NOT NULL,
                new_hex TEXT NOT NULL,
                description TEXT NOT NULL,
                PRIMARY KEY (sha256, seq)
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_ann_sha_kind ON annotations(sha256, kind)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        onCreate(db)
    }

    data class LoadedProjectState(
        val hasRows: Boolean,
        val renames: Map<Long, String>,
        val comments: Map<Long, String>,
        val bookmarks: LinkedHashMap<Long, String>,
        val notes: String,
        val patches: List<BinaryBuffer.PatchRecord>
    )

    fun loadProject(sha256: String): LoadedProjectState {
        val db = readableDatabase
        val renames = HashMap<Long, String>()
        val comments = HashMap<Long, String>()
        val bookmarks = LinkedHashMap<Long, String>()
        var hasRows = false

        db.query(
            "annotations",
            arrayOf("kind", "addr", "value"),
            "sha256 = ?",
            arrayOf(sha256),
            null,
            null,
            "addr ASC"
        ).use { c ->
            while (c.moveToNext()) {
                hasRows = true
                val kind = c.getString(0)
                val addr = c.getLong(1)
                val value = c.getString(2)
                when (kind) {
                    KIND_RENAME -> renames[addr] = value
                    KIND_COMMENT -> comments[addr] = value
                    KIND_BOOKMARK -> bookmarks[addr] = value
                }
            }
        }

        var notes = ""
        db.query("notes", arrayOf("body"), "sha256 = ?", arrayOf(sha256), null, null, null).use { c ->
            if (c.moveToFirst()) {
                hasRows = true
                notes = c.getString(0)
            }
        }

        val patches = ArrayList<BinaryBuffer.PatchRecord>()
        db.query(
            "patches",
            arrayOf("file_offset", "vaddr", "old_hex", "new_hex", "description"),
            "sha256 = ?",
            arrayOf(sha256),
            null,
            null,
            "seq ASC"
        ).use { c ->
            while (c.moveToNext()) {
                hasRows = true
                val off = c.getInt(0)
                val va = c.getLong(1)
                val oldHex = c.getString(2)
                val newHex = c.getString(3)
                val desc = c.getString(4)
                if (off >= 0 && newHex.isNotEmpty()) {
                    val oldB = if (oldHex.isNotEmpty()) Arm64Patcher.parseHexBytes(oldHex) else ByteArray(0)
                    val newB = Arm64Patcher.parseHexBytes(newHex)
                    patches.add(BinaryBuffer.PatchRecord(off, va, oldB, newB, desc))
                }
            }
        }

        return LoadedProjectState(hasRows, renames, comments, bookmarks, notes, patches)
    }

    fun saveProject(
        sha256: String,
        renames: Map<Long, String>,
        comments: Map<Long, String>,
        bookmarks: Map<Long, String>,
        notes: String,
        patches: List<BinaryBuffer.PatchRecord>
    ) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.delete("annotations", "sha256 = ?", arrayOf(sha256))
            val cv = ContentValues(4)
            fun insertMap(kind: String, map: Map<Long, String>) {
                for ((addr, value) in map) {
                    cv.clear()
                    cv.put("sha256", sha256)
                    cv.put("kind", kind)
                    cv.put("addr", addr)
                    cv.put("value", value)
                    db.insertWithOnConflict("annotations", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
                }
            }
            insertMap(KIND_RENAME, renames)
            insertMap(KIND_COMMENT, comments)
            insertMap(KIND_BOOKMARK, bookmarks)

            val noteCv = ContentValues(2)
            noteCv.put("sha256", sha256)
            noteCv.put("body", notes)
            db.insertWithOnConflict("notes", null, noteCv, SQLiteDatabase.CONFLICT_REPLACE)

            db.delete("patches", "sha256 = ?", arrayOf(sha256))
            val pCv = ContentValues(7)
            for (i in patches.indices) {
                val p = patches[i]
                pCv.clear()
                pCv.put("sha256", sha256)
                pCv.put("seq", i)
                pCv.put("file_offset", p.fileOffset)
                pCv.put("vaddr", p.vaddr)
                pCv.put("old_hex", Arm64Patcher.formatHexBytes(p.oldBytes))
                pCv.put("new_hex", Arm64Patcher.formatHexBytes(p.newBytes))
                pCv.put("description", p.description)
                db.insertWithOnConflict("patches", null, pCv, SQLiteDatabase.CONFLICT_REPLACE)
            }

            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    companion object {
        private const val DB_NAME = "droidlens_projects.db"
        private const val DB_VERSION = 1
        private const val KIND_RENAME = "RENAME"
        private const val KIND_COMMENT = "COMMENT"
        private const val KIND_BOOKMARK = "BOOKMARK"

        @Volatile
        private var instance: ProjectDatabase? = null

        fun getInstance(context: Context): ProjectDatabase {
            return instance ?: synchronized(this) {
                instance ?: ProjectDatabase(context).also { instance = it }
            }
        }
    }
}
