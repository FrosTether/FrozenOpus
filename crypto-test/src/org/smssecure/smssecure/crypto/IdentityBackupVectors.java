package org.smssecure.smssecure.crypto;
import java.util.Arrays;
import java.security.GeneralSecurityException;
public final class IdentityBackupVectors {
  private static void check(boolean ok){if(!ok)throw new AssertionError();}
  private static void reject(byte[] b,char[] p)throws Exception {
    try { byte[] seed=IdentityBackup.open(b,p); Arrays.fill(seed,(byte)0); throw new AssertionError("Accepted invalid backup"); }
    catch(GeneralSecurityException expected){}
  }
  public static void main(String[] args)throws Exception {
    byte[] seed=FrostedPqIdentity.newSeed();
    char[] p="a fresh disposable recovery passphrase".toCharArray();
    byte[] a=IdentityBackup.seal(seed,p),b=IdentityBackup.seal(seed,p);
    check(a.length==IdentityBackup.SIZE && !Arrays.equals(a,b));
    byte[] restored=IdentityBackup.open(a,p);
    check(Arrays.equals(seed,restored));
    try(FrostDrop first=new FrostDrop(seed); FrostDrop second=new FrostDrop(restored)){
      check(Arrays.equals(first.self.hash(),second.self.hash()));
    }
    reject(a,"wrong disposable passphrase".toCharArray());
    for(int i:new int[]{0,8,24,36,a.length-1}) {byte[] bad=a.clone();bad[i]^=1; reject(bad,p);}
    reject(Arrays.copyOf(a,a.length-1),p);
    reject(Arrays.copyOf(a,a.length+1),p);
    Arrays.fill(seed,(byte)0); Arrays.fill(restored,(byte)0); Arrays.fill(p,'\0');
    System.out.println("PASS identity backup, fresh salt/nonce, exact identity recovery, wrong passphrase, header/ciphertext tamper, truncation and trailing bytes.");
  }
}
