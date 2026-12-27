# PIN rooms over the Qore relay

Rooms run between the members' phones. No server knows that a room exists, who is in it, or its PIN. The Qore relay only passes sealed messages along; its format is in `docs/RELAY.md` in [frost-qore](https://github.com/FrosTether/frost-qore). The code is in `src/org/smssecure/smssecure/relay`, the Android side in `src/org/smssecure/smssecure/rooms`, and the screens in `assets/rooms`. `install.py` adds them to the app, and sets which relay nodes it talks to.

## Keys

- **Phone:** its P-256 key, kept in the Android keystore. Its id is the SHA-256 of the public key. There are no accounts. It is separate from the Wave identity, and Wave's safety codes don't cover rooms.
- **Personal address:** an X25519 view key. Letters for this phone alone are sealed to it.
- **Room messages key:** an X25519 view key all members share. One sealed message reaches everyone.
- **Room invite key:** an X25519 view key all members share, for people asking to come in.

Every message is signed by the phone that wrote it, for the address it was written to. A member can't write in another's name, or pass a letter on as if it had been written to someone else.

## Coming in

1. The room code is 26 letters and digits: the first 128 bits of `SHA-256("qore-room-invite-v1" ‖ invite address)`.
2. The invite address is posted where only people with the code can find it, and again each week. A false one doesn't match the code.
3. The new phone seals a request to the invite address: `scrypt(PIN, invite address)`, its key, its address and its profile.
4. A member's phone checks the PIN and sends back the room's keys and members, or a refusal.

A member can also send someone an invitation straight to their address, for example after finding it by phone number. It carries the code and the proof of the PIN, so the person only has to say yes.

At least one member's phone has to be connected for someone to come in.

**Guessing.** Nothing posted lets anyone without the room's keys test PINs on their own computer. Each guess needs an answer from a member's phone. After 20 wrong tries the code locks until the owner sets a new PIN. Someone who has the code can lock it on purpose that way.

## Changes

| Change | Who | What happens |
|---|---|---|
| New PIN | Owner | New keys and a new code |
| Remove someone | Owner | New keys and a new code go to everyone else. The person is told |
| Leave | Anyone | The owner's phone gives everyone else a new messages key. The code stays |
| Rename, close | Owner | Phones ignore it from anyone else |

If the owner leaves, the room goes on, but nobody can remove people or change the PIN.

## Limits

- Room messages last 7 days on the relay. A phone that is off longer misses them. Invitations and new keys last 14 days.
- Someone who comes in can read back to the last change of the messages key, at most 7 days.
- There is no forward secrecy inside a room: whoever steals a phone's room keys can open that room's messages still on the relay. X25519 doesn't resist a quantum computer either.
- Up to 256 KB per message.
- Someone who leaves keeps the invite key until the owner next changes the PIN, so they could still read requests to join.
- Messages come in while the Rooms screen is open. There are no notifications yet.
- The files on the phone are encrypted with a keystore key that doesn't ask for the screen lock itself, unlike the Wave key. The app's unlock screen comes first.
- Builds with rooms ask Android for internet access, which the SMS app alone doesn't need.
- There is one relay so far. Rooms stop while it is down. It sees the network address of each phone, when it sends, and which messages it fetches, but not what they say. The connection to it is not encrypted, so someone watching that connection sees the same.
- Nobody outside the project has reviewed this.
