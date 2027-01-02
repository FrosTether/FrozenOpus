// SPDX-License-Identifier: AGPL-3.0-only
package org.smssecure.smssecure.crypto;

import java.io.*;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.*;
import org.signal.libsignal.protocol.*;
import org.signal.libsignal.protocol.ecc.*;
import org.signal.libsignal.protocol.kem.*;
import org.signal.libsignal.protocol.message.*;
import org.signal.libsignal.protocol.state.*;
import org.signal.libsignal.protocol.state.impl.InMemorySignalProtocolStore;
import org.signal.libsignal.protocol.util.KeyHelper;

/** One libsignal device per signed Wave. Only the encrypted local snapshot contains private records.
 * Load a private copy per operation and commit changes atomically before publishing the output. */
public final class SignalChannel {
  private static final int VERSION = 0x4c534731, PRE = 1, SIGNED = 2, PQ = 3;
  private static final byte[] ACK = {70,79,65,49};
  private final InMemorySignalProtocolStore store;
  private final SignalProtocolAddress local;
  private SignalProtocolAddress peer;
  private boolean otrRequired;

  private static SignalProtocolAddress address(IdentityKey identity) throws Exception {
    ByteBuffer bytes = ByteBuffer.wrap(MessageDigest.getInstance("SHA-256").digest(identity.serialize()));
    return new SignalProtocolAddress(new UUID(bytes.getLong(),bytes.getLong()).toString(),1);
  }

  private SignalChannel(IdentityKeyPair keys, int registration) throws Exception {
    store = new InMemorySignalProtocolStore(keys,registration);
    local = address(keys.getPublicKey());
  }

  public static SignalChannel create() throws Exception {
    return new SignalChannel(IdentityKeyPair.generate(),KeyHelper.generateRegistrationId(false));
  }

  private static byte[] pack(int number, byte[]... parts) {
    int size=8;
    for (byte[] part:parts) size = Math.addExact(size,4 + part.length);
    ByteBuffer out = ByteBuffer.allocate(size).putInt(VERSION).putInt(number);
    for (byte[] part:parts) out.putInt(part.length).put(part);
    return out.array();
  }

  private static ByteBuffer reader(byte[] frame) {
    if (WireProfile.identify(frame) != WireProfile.FROZEN_LSG1 || frame.length < 8)
      throw new SecurityException("Incompatible protocol");
    ByteBuffer in=ByteBuffer.wrap(frame);
    if (in.getInt()!=VERSION) throw new SecurityException("Incompatible protocol");
    return in;
  }

  private static byte[] part(ByteBuffer in) {
    int n=in.getInt();
    if (n<=0 || n>in.remaining()) throw new SecurityException("Truncated frame");
    byte[] data=new byte[n];
    in.get(data);
    return data;
  }

  private static void done(ByteBuffer in) {
    if (in.hasRemaining()) throw new SecurityException("Trailing data");
  }

  public byte[] offer() throws Exception {
    if (peer!=null || store.containsPreKey(PRE)) throw new IllegalStateException();
    ECKeyPair one=ECKeyPair.generate(), signed=ECKeyPair.generate();
    KEMKeyPair kem=KEMKeyPair.generate(KEMKeyType.KYBER_1024);
    IdentityKeyPair identity=store.getIdentityKeyPair();
    byte[] spk=signed.getPublicKey().serialize(), kpk=kem.getPublicKey().serialize();
    byte[] sig=identity.getPrivateKey().calculateSignature(spk);
    byte[] ksig=identity.getPrivateKey().calculateSignature(kpk);
    long now=System.currentTimeMillis();
    store.storePreKey(PRE,new PreKeyRecord(PRE,one));
    store.storeSignedPreKey(SIGNED,new SignedPreKeyRecord(SIGNED,now,signed,sig));
    store.storeKyberPreKey(PQ,new KyberPreKeyRecord(PQ,now,kem,ksig));
    return pack(store.getLocalRegistrationId(),identity.getPublicKey().serialize(),
        one.getPublicKey().serialize(),spk,sig,kpk,ksig);
  }

  /** Call only after signature verification and approval of the requesting Wave. */
  public byte[] accept(byte[] offer) throws Exception {
    if (peer!=null || store.containsPreKey(PRE)) throw new IllegalStateException();
    ByteBuffer in=reader(offer);
    int registration=in.getInt();
    if (registration<1 || registration>16383) throw new SecurityException();
    IdentityKey identity=new IdentityKey(part(in));
    PreKeyBundle bundle=new PreKeyBundle(registration,1,PRE,new ECPublicKey(part(in)),
        SIGNED,new ECPublicKey(part(in)),part(in),identity,PQ,new KEMPublicKey(part(in)),part(in));
    done(in);
    peer=address(identity);
    new SessionBuilder(store,peer,local).process(bundle);
    return encrypt(ACK);
  }

  /** The signed response binds this prekey message to the exact original request. */
  public void finish(byte[] response) throws Exception {
    if (peer!=null || !store.containsPreKey(PRE)) throw new IllegalStateException();
    ByteBuffer in=reader(response);
    if (in.getInt()!=CiphertextMessage.PREKEY_TYPE) throw new SecurityException();
    PreKeySignalMessage message=new PreKeySignalMessage(part(in));
    done(in);
    peer=address(message.getIdentityKey());
    byte[] clear=new SessionCipher(store,local,peer).decrypt(message);
    if (!MessageDigest.isEqual(clear,ACK)) throw new SecurityException("No confirmation");
  }

  public byte[] encrypt(byte[] clear) throws Exception {
    if (peer==null || clear.length==0 || clear.length>24576) throw new SecurityException();
    CiphertextMessage message=new SessionCipher(store,local,peer).encrypt(clear);
    return pack(message.getType(),message.serialize());
  }

  public byte[] decrypt(byte[] frame) throws Exception {
    if (peer==null || frame.length>Ice.MAX) throw new SecurityException();
    ByteBuffer in=reader(frame);
    int kind=in.getInt();
    byte[] data=part(in);
    done(in);
    SessionCipher cipher=new SessionCipher(store,local,peer);
    if (kind==CiphertextMessage.WHISPER_TYPE) return cipher.decrypt(new SignalMessage(data));
    if (kind!=CiphertextMessage.PREKEY_TYPE) throw new SecurityException();
    // A responder can send multiple prekey messages before the first return message.
    PreKeySignalMessage message=new PreKeySignalMessage(data);
    if (!message.getIdentityKey().equals(store.getIdentity(peer))) throw new SecurityException();
    return cipher.decrypt(message);
  }

  public String sessionId() { return local.getName(); }
  public String remoteId() { return peer.getName(); }
  public boolean requiresOtr() { return otrRequired; }
  public void requireOtr() { otrRequired=true; }

  public byte[] save() throws Exception {
    byte[] secret=store.getIdentityKeyPair().serialize();
    try {
      int reg=store.getLocalRegistrationId();
      if (peer==null) return pack(reg,secret,store.loadPreKey(PRE).serialize(),
          store.loadSignedPreKey(SIGNED).serialize(),store.loadKyberPreKey(PQ).serialize());
      SessionRecord record=store.loadSession(peer);
      if (record.getSessionVersion()<4) throw new SecurityException();
      return pack(-reg,secret,record.serialize(),new byte[]{(byte)(otrRequired?1:0)});
    } finally { Arrays.fill(secret,(byte)0); }
  }

  public static SignalChannel restore(byte[] saved) throws Exception {
    ByteBuffer in=reader(saved);
    int reg=in.getInt();
    if (reg==0 || reg < -16383 || reg > 16383) throw new SecurityException();
    byte[] secret=part(in);
    SignalChannel c;
    try { c=new SignalChannel(new IdentityKeyPair(secret),Math.abs(reg)); }
    finally { Arrays.fill(secret,(byte)0); }
    if (reg>0) {
      c.store.storePreKey(PRE,new PreKeyRecord(part(in)));
      c.store.storeSignedPreKey(SIGNED,new SignedPreKeyRecord(part(in)));
      c.store.storeKyberPreKey(PQ,new KyberPreKeyRecord(part(in)));
    } else {
      SessionRecord record=new SessionRecord(part(in));
      IdentityKey remote=record.getRemoteIdentityKey();
      if (record.getSessionVersion()<4 ||
          !record.getLocalIdentityKey().equals(c.store.getIdentityKeyPair().getPublicKey()))
        throw new SecurityException();
      c.peer=address(remote);
      c.store.saveIdentity(c.peer,remote);
      c.store.storeSession(c.peer,record);
      byte[] mode=part(in);
      if (mode.length!=1 || (mode[0]!=0 && mode[0]!=1)) throw new SecurityException();
      c.otrRequired=mode[0]==1;
    }
    done(in);
    return c;
  }
}
