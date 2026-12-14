package com.droidlens.app

import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** Replace the directory entry, never truncate an inode that a reader may have mapped. */
internal object BinaryFileWriter {
    fun replace(destination: File, write: (OutputStream) -> Unit) {
        val target = destination.absoluteFile
        val directory = checkNotNull(target.parentFile)
        check(directory.isDirectory || directory.mkdirs()) { "Cannot create binary cache directory" }
        val temporary = File.createTempFile(".droidlens-", ".part", directory)
        try {
            FileOutputStream(temporary).use { write(it) }
            Files.move(temporary.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } finally {
            temporary.delete()
        }
    }
}
