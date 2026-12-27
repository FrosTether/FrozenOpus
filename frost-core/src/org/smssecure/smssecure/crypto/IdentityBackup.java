// FrozenOpus — GPL-3.0-or-later
package org.smssecure.smssecure.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/** Portable, authenticated backup of the existing FrozenOpus identity seed, not session keys.
 * Fixed format; reject unfamiliar formats rather than guessing wallet/recovery compatibility. */
public final class IdentityBackup {
  private static final byte[] MAGIC = "FROSTID1".getBytes(StandardCharsets.US_ASCII);
  private static final int SALT = 16, IV = 12, MASTER = 32, TAG = 16, HEADER = 8 + SALT + IV;
  public static final int SIZE = HEADER + MASTER + TAG;

  private IdentityBackup() {}

  private static byte[] derive(char[] pass, byte[] salt) throws GeneralSecurityException {
    if (pass == null || pass.length < 15 || pass.length > 256)
      throw new GeneralSecurityException("Use a unique 15–256 character recovery passphrase");
    byte[] key = new byte[32];
    Argon2Parameters p = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
        .withVersion(Argon2Parameters.ARGON2_VERSION_13).withSalt(salt)
        .withMemoryAsKB(65536).withIterations(3).withParallelism(1).build();
    try {
      Argon2BytesGenerator g = new Argon2BytesGenerator();
      g.init(p);
      g.generateBytes(pass, key);
      return key;
    } catch (RuntimeException e) {
      Arrays.fill(key, (byte)0);
      throw new GeneralSecurityException("Recovery derivation failed", e);
    } finally { p.clear(); }
  }

  public static byte[] seal(byte[] seed, char[] pass) throws GeneralSecurityException {
    if (seed == null || seed.length != MASTER) throw new GeneralSecurityException("Invalid identity");
    byte[] salt = new byte[SALT], iv = new byte[IV];
    SecureRandom random = new SecureRandom();
    random.nextBytes(salt); random.nextBytes(iv);
    byte[] header = ByteBuffer.allocate(HEADER).put(MAGIC).put(salt).put(iv).array();
    byte[] key = derive(pass, salt);
    try {
      Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
      c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
      c.updateAAD(header);
      return ByteBuffer.allocate(SIZE).put(header).put(c.doFinal(seed)).array();
    } finally { Arrays.fill(key, (byte)0); }
  }

  public static byte[] open(byte[] backup, char[] pass) throws GeneralSecurityException {
    if (backup == null || backup.length != SIZE ||
        !Arrays.equals(MAGIC, Arrays.copyOf(backup,MAGIC.length)))
      throw new GeneralSecurityException("Not a FrozenOpus FROSTID1 backup");
    byte[] salt = Arrays.copyOfRange(backup,8,8+SALT);
    byte[] key = derive(pass,salt);
    try {
      Cipher c=Cipher.getInstance("AES/GCM/NoPadding");
      c.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,backup,8+SALT,IV));
      c.updateAAD(backup,0,HEADER);
      byte[] seed=c.doFinal(backup,HEADER,MASTER+TAG);
      if(seed.length!=MASTER) { Arrays.fill(seed,(byte)0); throw new GeneralSecurityException("Bad seed"); }
      return seed;
    } finally { Arrays.fill(key,(byte)0); }
  }
}
