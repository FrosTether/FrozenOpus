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
    fun submit(context: Context, recipient: String, sim: Int, caption: String, payload: ByteArray,
               name: String, mime: String) {
        val settings = Settings().apply {
            useSystemSending = true
            group = false
            if (sim >= 0) subscriptionId = sim
        }
        val message = Message(caption, arrayOf(recipient))
        message.addMedia(payload, mime, name, name)
        val transaction = Transaction(context, settings)
        check(transaction.checkMMS(message))
        transaction.setExplicitBroadcastForSentMms(Intent(context, MmsSentReceiver::class.java))
        transaction.sendNewMessage(message)
    }
}
