"""Regression checks on a fresh, generated Fossify tree. Run after brand.py."""
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

main = Path(sys.argv[1]) / 'app/src/main'
pkg = main / 'kotlin/org/fossify/messages'
thread = (pkg / 'activities/ThreadActivity.kt').read_text()
layout = ET.parse(main / 'res/layout/activity_thread.xml')
attr = '{http://schemas.android.com/apk/res/android}'
editor, = [v for v in layout.iter() if v.get(attr + 'id') == '@+id/frozen_draft']
assert editor.get(attr + 'saveEnabled') == 'false'
assert editor.get(attr + 'imeOptions') == 'flagNoPersonalizedLearning'
composer = thread.split('private fun bindWaveComposer()',1)[1].split('private fun handleItemClick',1)[0]
assert 'WaveTransport.encrypt(' in composer
for unsafe in ['sendMessageCompat(', 'sendNormalMessage(', 'saveSmsDraft(', 'threadTypeMessage']:
    assert unsafe not in composer
assert 'private fun sendMessage() {\n        if (!allowPlainSend())' in thread
assert 'private fun saveDraftMessage() {\n        if (!allowPlainSend())' in thread
assert 'protectedThread(this, peer)' in (pkg / 'messaging/Messaging.kt').read_text()
assert 'protectedThread(context, peer)' in (pkg / 'receivers/ScheduledMessageReceiver.kt').read_text()
assert 'check(transaction.checkMMS(message))' in (main / 'kotlin/WaveMms.kt').read_text()
assert ET.parse(main / 'AndroidManifest.xml').find('application').get(attr+'allowBackup') == 'false'
print('Private composer, draft, background send and MMS guards present.')
splash=(pkg / 'activities/SplashActivity.kt').read_text()
assert 'SmsStartActivity.isDefault(this)' in splash
assert 'startActivity(Intent(this, org.smssecure.smssecure.drop.SmsStartActivity::class.java))' in splash
wave=(main / 'java/org/smssecure/smssecure/drop/WaveActivity.java').read_text()
assert 'if (!store.hasIdentity() && !createRequested)' in wave
assert 'sms.setEnabled(false)' not in wave
start=(main / 'java/org/smssecure/smssecure/drop/SmsStartActivity.java').read_text()
assert 'createRequestRoleIntent' in start and 'DropStore' not in start
assert 'roles.isRoleHeld(RoleManager.ROLE_SMS)' in start
assert 'MainActivity.class' in start and 'MainActivity::class.java' in splash
assert 'binding.frozenStart.setOnClickListener { chooseTransport() }' in thread
assert 'binding.frozenStart.beVisibleIf(number != null && !secure)' in thread
assert 'Intent.ACTION_CREATE_DOCUMENT' in wave and 'store.restoreIdentity(blob,pass)' in wave
store=(main / 'java/org/smssecure/smssecure/drop/DropStore.java').read_text()
assert 'Existing identity differs; never overwrite it' in store
print('Optional SMS startup, explicit first identity creation and encrypted recovery gates present.')

assert 'binding.frozenSend.setOnLongClickListener { chooseTransport(); true }' in thread
assert 'binding.frozenPlain.performClick()' in thread
assert 'WaveRoute.MESSAGE -> "Private attachment · Open to verify"' in (pkg/'adapters/BaseConversationsAdapter.kt').read_text()
