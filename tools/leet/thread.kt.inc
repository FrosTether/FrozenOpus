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
        binding.frozenStart.text = if (protect) "Review secure session" else "Start encrypted session"
        binding.frozenBar.beVisibleIf(secure)
        if (!isRecycleBin && !isSpecialNumber()) binding.messageHolder.root.beVisibleIf(!secure && participants.isNotEmpty())
        if (number == null || !isActivityVisible || FrozenGate.needsUnlock()) return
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

    private fun bindWaveComposer() {
        binding.frozenStart.setOnClickListener { showWave() }
        binding.frozenStatus.setOnClickListener { showWave() }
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
            WaveTransport.encrypt(this, number, waveSim(), draft) { submitted ->
                if (!isDestroyed && !isFinishing) {
                    sendingPrivate = false
                    binding.frozenSend.isEnabled = true
                    if (submitted && privateRecipient == number && binding.frozenDraft.text.toString() == draft) {
                        binding.frozenDraft.text.clear()
                    }
                    if (isActivityVisible && !FrozenGate.needsUnlock()) {
                        val outcome = if (submitted) "Encrypted MMS submitted"
                            else "Could not submit encrypted MMS. Check the session, SIM and permissions."
                        android.widget.Toast.makeText(this, outcome, android.widget.Toast.LENGTH_LONG).show()
                    }
                }
            }
        }
    }
