import com.aprisma.util.AESEncryption;
import java.io.BufferedReader;
import java.io.Console;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Thin CLI wrapper around DX NetOps Spectrum's own com.aprisma.util.AESEncryption
 * class, so decryption of NCM credential attributes is delegated entirely
 * to the product's real implementation instead of being reimplemented.
 *
 * This avoids having to reproduce the key-derivation/cipher/padding logic
 * ourselves (and any future risk of that drifting from CA's actual code).
 *
 * The base key is NOT stored in this class. It lives in a
 * sidecar file (basekey.enc) as
 *     salt(16) || iv(12) || AES-GCM(baseKey) + 16-byte tag
 * encrypted under a key derived from an operator passphrase with
 * PBKDF2WithHmacSHA256. The salt and IV are not secret; they sit in the
 * file header because the decryptor needs them to re-derive the key.
 *
 * At runtime the passphrase is the FIRST line on stdin (before any
 * ciphertext), so it never appears in argv or the environment. The Python
 * caller prompts for it and forwards it. If NCM_DECRYPT_KEY is set in the
 * environment it is used as the base key directly and no passphrase line is
 * expected.
 *
 * One-time setup (creates basekey.enc; needs an interactive terminal):
 *   java -cp util100.jar:bcFIPS.jar:. NcmDecrypt --wrap [path/to/basekey.enc]
 * Prompts (no echo) for the base key, then a passphrase (twice). Press Enter
 * at the passphrase prompt to have a random one generated and shown once.
 *
 * Usage:
 *   java -Dncm.keyfile=basekey.enc -cp util100.jar:bcFIPS.jar:. NcmDecrypt
 * Reads the passphrase (first line), replies "__READY__" once the key is
 * unwrapped (or exits non-zero), then reads one "dot.decimal.ciphertext" value per line from stdin (the exact
 * format Spectrum's REST API renders an encrypted OctetString attribute
 * as), and writes one decrypted plaintext line per input line to stdout,
 * in the same order. An empty input line produces an empty output line.
 * A line that fails to decrypt produces the literal "__DECRYPT_FAILED__".
 */
public class NcmDecrypt
{
    private static final int SALT_LEN = 16;
    private static final int IV_LEN = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int PBKDF2_ITERATIONS = 600000;

    private static byte[] deriveKey(char[] passphrase, byte[] salt) throws Exception
    {
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, PBKDF2_ITERATIONS, 256);
        try
        {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
        }
        finally
        {
            spec.clearPassword();
        }
    }

    private static byte[] gcm(int mode, byte[] key, byte[] iv, byte[] data) throws Exception
    {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
        return c.doFinal(data);
    }

    /** Unwrap the base key from basekey.enc using the passphrase. */
    private static String unwrapBaseKey(char[] passphrase, String path) throws Exception
    {
        byte[] blob = Files.readAllBytes(Paths.get(path));
        if (blob.length < SALT_LEN + IV_LEN + GCM_TAG_BITS / 8)
        {
            throw new IllegalArgumentException("key file too short: " + path);
        }
        byte[] salt = Arrays.copyOfRange(blob, 0, SALT_LEN);
        byte[] iv = Arrays.copyOfRange(blob, SALT_LEN, SALT_LEN + IV_LEN);
        byte[] ct = Arrays.copyOfRange(blob, SALT_LEN + IV_LEN, blob.length);
        byte[] kek = deriveKey(passphrase, salt);
        try
        {
            byte[] plain = gcm(Cipher.DECRYPT_MODE, kek, iv, ct);
            try
            {
                return new String(plain, StandardCharsets.UTF_8);
            }
            finally
            {
                Arrays.fill(plain, (byte) 0);
            }
        }
        finally
        {
            Arrays.fill(kek, (byte) 0);
        }
    }

    /** 25 random chars (~125 bits) from an unambiguous alphabet, as XXXXX-XXXXX-... */
    private static char[] generatePassphrase()
    {
        final String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 symbols
        SecureRandom rnd = new SecureRandom();
        char[] out = new char[29];
        for (int i = 0; i < out.length; i++)
        {
            out[i] = (i % 6 == 5) ? '-' : alphabet.charAt(rnd.nextInt(32));
        }
        return out;
    }

    /** One-time: prompt for base key + passphrase, write basekey.enc. */
    private static void wrap(String path) throws Exception
    {
        Console con = System.console();
        if (con == null)
        {
            System.err.println("--wrap needs an interactive terminal.");
            System.exit(2);
        }
        char[] baseKey = con.readPassword("Spectrum base key: ");
        char[] p1 = con.readPassword(
                "New passphrase (press Enter to generate a random one): ");
        char[] p2;
        boolean generated = (p1 != null && p1.length == 0);
        if (generated)
        {
            p1 = generatePassphrase();
            p2 = p1;
        }
        else
        {
            p2 = con.readPassword("Repeat passphrase: ");
        }
        if (baseKey == null || baseKey.length == 0 || p1 == null || p1.length == 0
                || !Arrays.equals(p1, p2))
        {
            System.err.println("Empty input or passphrases do not match.");
            System.exit(2);
        }
        SecureRandom rnd = new SecureRandom();
        byte[] salt = new byte[SALT_LEN];
        byte[] iv = new byte[IV_LEN];
        rnd.nextBytes(salt);
        rnd.nextBytes(iv);
        byte[] kek = deriveKey(p1, salt);
        byte[] keyBytes = new String(baseKey).getBytes(StandardCharsets.UTF_8);
        byte[] ct = gcm(Cipher.ENCRYPT_MODE, kek, iv, keyBytes);
        byte[] out = new byte[SALT_LEN + IV_LEN + ct.length];
        System.arraycopy(salt, 0, out, 0, SALT_LEN);
        System.arraycopy(iv, 0, out, SALT_LEN, IV_LEN);
        System.arraycopy(ct, 0, out, SALT_LEN + IV_LEN, ct.length);
        Files.write(Paths.get(path), out);
        try
        {
            Files.setPosixFilePermissions(Paths.get(path),
                    java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        }
        catch (UnsupportedOperationException ignore) { }
        if (generated)
        {
            con.printf("%nGenerated passphrase (shown once, store it securely):%n    %s%n%n",
                    new String(p1));
        }
        Arrays.fill(baseKey, ' ');
        Arrays.fill(p1, ' ');
        Arrays.fill(p2, ' ');
        Arrays.fill(kek, (byte) 0);
        Arrays.fill(keyBytes, (byte) 0);
        System.err.println("Wrote " + path);
    }

    public static void main(String[] args) throws Exception
    {
        if (args.length > 0 && args[0].equals("--wrap"))
        {
            wrap(args.length > 1 ? args[1] : "basekey.enc");
            return;
        }

        BufferedReader in = new BufferedReader(
                new InputStreamReader(System.in, StandardCharsets.UTF_8));

        String baseKey = System.getenv("NCM_DECRYPT_KEY");
        if (baseKey == null || baseKey.isEmpty())
        {
            String pl = in.readLine();
            if (pl == null)
            {
                System.err.println("Expected passphrase as first stdin line.");
                System.exit(2);
            }
            char[] passphrase = pl.toCharArray();
            try
            {
                baseKey = unwrapBaseKey(passphrase,
                        System.getProperty("ncm.keyfile", "basekey.enc"));
            }
            catch (Exception e)
            {
                System.err.println("Could not unwrap base key (wrong passphrase "
                        + "or bad key file): " + e.getClass().getSimpleName());
                System.exit(3);
            }
            finally
            {
                Arrays.fill(passphrase, ' ');
            }
        }
        AESEncryption aes = new AESEncryption(baseKey);
        baseKey = null;
        // Handshake: tells the caller the passphrase was accepted, so a wrong
        // passphrase is reported at startup instead of on the first decrypt.
        System.out.println("__READY__");
        System.out.flush();

        String line;
        while ((line = in.readLine()) != null)
        {
            if (line.isEmpty())
            {
                System.out.println("");
                continue;
            }
            try
            {
                String[] parts = line.split("\\.");
                byte[] cipherBytes = new byte[parts.length];
                for (int i = 0; i < parts.length; i++)
                {
                    cipherBytes[i] = (byte) (Integer.parseInt(parts[i]) & 0xFF);
                }
                byte[] plain = aes.decrypt(cipherBytes);
                if (plain == null)
                {
                    System.out.println("__DECRYPT_FAILED__");
                }
                else
                {
                    System.out.println(new String(plain, StandardCharsets.UTF_8));
                }
            }
            catch (Exception e)
            {
                System.out.println("__DECRYPT_FAILED__");
            }
            System.out.flush();
        }
    }
}
