package com.example.unet

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale

class UNetLogger(private val maxEntries: Int = 200) {
  private val lock = Any()
  private val entries = ArrayDeque<String>(maxEntries)
  private val timeFormat = SimpleDateFormat("HH:mm:ss", Locale.US)

  private val _logsText = MutableStateFlow("")
  val logsText: StateFlow<String> = _logsText.asStateFlow()

  init {
    log("UNet initialized")
  }

  fun log(message: String) {
    val line = synchronized(lock) {
      val ts = timeFormat.format(Date())
      val entry = "[$ts] $message"
      if (entries.size >= maxEntries) {
        entries.removeFirst()
      }
      entries.addLast(entry)
      entries.joinToString("\n")
    }
    _logsText.value = line
  }

  fun getAllText(): String = _logsText.value

  fun clear() {
    val line = synchronized(lock) {
      entries.clear()
      val ts = timeFormat.format(Date())
      val entry = "[$ts] UNet initialized"
      entries.addLast(entry)
      entry
    }
    _logsText.value = line
  }
}
