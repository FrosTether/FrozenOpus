package org.smssecure.smssecure.rooms;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import org.smssecure.smssecure.relay.PhoneKey;

import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

/**
 * This phone's own key for rooms and the phone number directory. Android's keystore makes it and never lets it out, in
 * secure hardware where the phone has it, so a copied file can't pass for this phone. It is not the Wave identity.
 */
final class RoomsKey implements PhoneKey {
  private static final String STORE = "AndroidKeyStore", ALIAS = "frozenopus.rooms.phone.v1";
  private static final String DIRECTORY = "frosted-directory-v1\n";

  /** Made on first use. */
  @Override public byte[] publicKey() throws Exception {
    synchronized (RoomsKey.class) {
      KeyStore store = open();
      if (!store.containsAlias(ALIAS)) {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE);
        generator.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build());
        generator.generateKeyPair();
        store = open();
      }
      Certificate certificate = store.getCertificate(ALIAS);
      if (certificate == null) throw new GeneralSecurityException("Phone key is unavailable");
      return certificate.getPublicKey().getEncoded();
    }
  }

  /** Signs letters for rooms. Their prefix can never be the directory's. */
  @Override public byte[] sign(String prefix, byte[] rest) throws Exception {
    if (!prefix.startsWith("qore-") || !prefix.endsWith("\n")) throw new GeneralSecurityException("Unexpected signing prefix");
    byte[] start = prefix.getBytes("UTF-8");
    byte[] all = Arrays.copyOf(start, start.length + rest.length);
    System.arraycopy(rest, 0, all, start.length, rest.length);
    return sign(all);
  }

  String publicText() throws Exception { return Base64.encodeToString(publicKey(), Base64.NO_WRAP); }

  /** Signs one directory request. The fixed prefix keeps the signature useless for anything else. */
  String signRequest(String request) throws Exception {
    return Base64.encodeToString(sign((DIRECTORY + request).getBytes("UTF-8")), Base64.NO_WRAP);
  }

  private static byte[] sign(byte[] data) throws Exception {
    PrivateKey key = (PrivateKey) open().getKey(ALIAS, null);
    if (key == null) throw new GeneralSecurityException("Phone key is unavailable");
    Signature signature = Signature.getInstance("SHA256withECDSA");
    signature.initSign(key);
    signature.update(data);
    return signature.sign();
  }

  private static KeyStore open() throws Exception {
    KeyStore store = KeyStore.getInstance(STORE);
    store.load(null);
    return store;
  }
}
