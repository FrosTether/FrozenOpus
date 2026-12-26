// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.drop

import android.content.Context
import android.content.Intent
import com.klinker.android.send_message.Message
import com.klinker.android.send_message.Settings
import com.klinker.android.send_message.Transaction
import org.fossify.messages.receivers.MmsSentReceiver

internal object WaveMms {
    @JvmStatic
    fun submit(context: Context, recipient: String, sim: Int, caption: String, payload: ByteArray, wave: Boolean) {
        val settings = Settings().apply {
            useSystemSending = true
            group = false
            if (sim >= 0) subscriptionId = sim
        }
        val message = Message(caption, arrayOf(recipient))
        val name = if (wave) "FrozenWave.wav" else "Frozen.ice"
        message.addMedia(payload, if (wave) "audio/wav" else "application/octet-stream", name, name)
        val transaction = Transaction(context, settings)
        check(transaction.checkMMS(message))
        transaction.setExplicitBroadcastForSentMms(Intent(context, MmsSentReceiver::class.java))
        transaction.sendNewMessage(message)
    }
}
