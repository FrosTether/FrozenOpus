    // The private editor never participates in Fossify's SMS draft, forwarding or scheduling paths.
    private var privateRecipient: String? = null
    private var plainOverride: String? = null
    private var sendingPrivate = false

    private fun waveNumber(): String? {
        if (isRecycleBin || participants.size != 1 || isSpecialNumber()) return null
        val number = participants.getAddresses().distinct().singleOrNull() ?: return null
        return WaveTransport.number(this, number).takeIf { it.isNotBlank() }
    }

    private fun waveSim() = availableSIMCards.getOrNull(currentSIMCardIndex)?.subscriptionId
        ?: SmsManager.getDefaultSmsSubscriptionId()

    private fun inboundPart(message: Message, number: String): android.net.Uri? {
        val parts = message.attachment?.attachments ?: return null
        if (message.threadId != threadId || message.isScheduled ||
            !WaveRoute.incoming(message.body, message.isMMS && message.isReceivedMessage(),
                participants.size == 1, WaveTransport.number(this, message.senderPhoneNumber) == number, parts.size)
        ) return null
        val uri = parts.single().getUri()
        return uri.takeIf { it.scheme == "content" && it.authority == "mms" &&
            it.pathSegments.lastOrNull()?.toLongOrNull() != null }
    }

    private fun showWave(message: Message? = null) {
        val number = waveNumber() ?: return
        if (FrozenGate.needsUnlock() || !isActivityVisible) return
        val screen = Intent(this, WaveActivity::class.java)
            .putExtra("participant", number).putExtra("sim", waveSim())
        if (message != null) {
            screen.data = inboundPart(message, number) ?: return
            screen.putExtra("caption", message.body)
            if (message.subscriptionId >= 0) screen.putExtra("sim", message.subscriptionId)
        }
        plainOverride = null
        startActivity(screen)
    }

    private fun allowPlainSend(): Boolean {
        if (FrozenGate.needsUnlock() || participants.isEmpty()) return false
        val number = waveNumber() ?: return privateRecipient == null
        return WaveRoute.allowPlain(WaveTransport.protectedThread(this, number), plainOverride == number)
    }

    private fun updateWaveComposer() {
        val number = waveNumber()
        if (number != privateRecipient) binding.frozenDraft.text.clear()
        if (number != plainOverride) plainOverride = null
        val protect = number != null && WaveTransport.protectedThread(this, number)
        privateRecipient = if (protect && number != plainOverride) number else null
        val secure = privateRecipient != null
        binding.frozenStart.beVisibleIf(number != null && !secure)
        binding.frozenStart.text = "SMS/MMS · Unencrypted  ▾"
        binding.frozenStatus.text = "Private only  ▾"
        binding.frozenBar.beVisibleIf(secure)
        if (!isRecycleBin && !isSpecialNumber()) binding.messageHolder.root.beVisibleIf(!secure && participants.isNotEmpty())
        if (number == null || !isActivityVisible || FrozenGate.needsUnlock()) return
        org.smssecure.smssecure.drop.WaveQuiet.check(this)
        // New keys would make unopened messages unreadable, so those come first.
        if (org.smssecure.smssecure.drop.WaveQuiet.waiting(this, number) > 0) return
        val incoming = messages.lastOrNull {
            WaveRoute.control(it.body) && inboundPart(it, number) != null
        } ?: return
        // Prompt once for the latest control in this thread. Older controls remain tappable.
        val seen = getSharedPreferences("wave-prompts", MODE_PRIVATE)
        val key = "thread-" + threadId
        if (incoming.id <= seen.getLong(key,-1L) ||
            incoming.millis() <= System.currentTimeMillis() - 86400000L) return
        seen.edit().putLong(key,incoming.id).apply()
        showWave(incoming)
    }

    // Per-conversation transport picker. Choosing a transport never sends a draft.
    private fun chooseTransport() {
        val peer = waveNumber() ?: return
        if (!isActivityVisible || FrozenGate.needsUnlock()) return
        val hasProtection = WaveTransport.protectedThread(this, peer)
        val isPrivate = privateRecipient == peer
        val choices = when {
            isPrivate -> arrayOf("Session and timer", "Use unencrypted SMS/MMS")
            hasProtection -> arrayOf("Return to private composer", "Session and timer", "Keep using SMS/MMS")
            else -> arrayOf("Start encrypted session", "Keep using SMS/MMS")
        }
        android.app.AlertDialog.Builder(this)
            .setTitle(if (isPrivate) "Private messages only" else "SMS/MMS · Unencrypted")
            .setItems(choices) { _, index ->
                if (peer == waveNumber() && isActivityVisible && !FrozenGate.needsUnlock()) {
                    when {
                        isPrivate && index == 1 -> binding.frozenPlain.performClick()
                        !isPrivate && hasProtection && index == 0 -> {
                            plainOverride = null
                            updateWaveComposer()
                        }
                        index == 0 || (hasProtection && index == 1) -> showWave()
                        else -> Unit
                    }
                }
            }
            .setNegativeButton("Cancel", null).show()
    }

    private fun bindWaveComposer() {
        binding.frozenStart.setOnClickListener { chooseTransport() }
        binding.frozenStatus.setOnClickListener { chooseTransport() }
        binding.frozenSend.setOnLongClickListener { chooseTransport(); true }
        binding.frozenPlain.setOnClickListener {
            val number = privateRecipient ?: return@setOnClickListener
            android.app.AlertDialog.Builder(this)
                .setTitle("Use ordinary SMS/MMS?")
                .setMessage("Messages to $number will be unencrypted. Your private draft will be cleared. Secure mode resumes when you leave.")
                .setNegativeButton("Stay secure", null)
                .setPositiveButton("Use SMS") { _,_ ->
                    if (number == waveNumber() && !FrozenGate.needsUnlock()) {
                        binding.frozenDraft.text.clear()
                        plainOverride = number
                        updateWaveComposer()
                    }
                }.show()
        }
        binding.frozenSend.setOnClickListener {
            val number = privateRecipient ?: return@setOnClickListener
            val draft = binding.frozenDraft.text.toString()
            if (sendingPrivate || draft.isBlank() || number != waveNumber() ||
                FrozenGate.needsUnlock() || !isActivityVisible) return@setOnClickListener
            sendingPrivate = true
            binding.frozenSend.isEnabled = false
            WaveTransport.encrypt(this, number, waveSim(), draft) { result ->
                val submitted = result == WaveTransport.SENT
                if (!isDestroyed && !isFinishing) {
                    sendingPrivate = false
                    binding.frozenSend.isEnabled = true
                    if (submitted && privateRecipient == number && binding.frozenDraft.text.toString() == draft) {
                        binding.frozenDraft.text.clear()
                    }
                    if (isActivityVisible && !FrozenGate.needsUnlock()) {
                        val outcome = when (result) {
                            WaveTransport.SENT -> "Encrypted MMS submitted"
                            WaveTransport.REQUESTED -> "New keys requested by MMS. Your message is kept here. Send it after the reply."
                            WaveTransport.WAITING -> "Waiting for the other phone's keys. Your message is kept here."
                            WaveTransport.OPEN_FIRST -> "This session was closed. Open the messages waiting here first, then send."
                            else -> "Could not submit encrypted MMS. Check the session, SIM and permissions."
                        }
                        android.widget.Toast.makeText(this, outcome, android.widget.Toast.LENGTH_LONG).show()
                    }
                }
            }
        }
    }
