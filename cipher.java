import java.util.Base64;
import java.security.SecureRandom;

// Question 2 Code
public class cipher {

    // XOR two byte arrays
    static byte[] xor(byte[] a, byte[] b) {
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            out[i] = (byte)(a[i] ^ b[i]);
        }
        return out;
    }

    // Convert bytes to hex string
    static String toHex(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (byte b : data) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    public static void main(String[] args) {
        String plaintext = "MY NAME IS UNKNOWN";
        byte[] pt = plaintext.getBytes();

        // Generate a random key of the same length
        byte[] key = new byte[pt.length];
        new SecureRandom().nextBytes(key);

        // Encrypt (XOR plaintext with key)
        byte[] ct = xor(pt, key);

        // Decrypt (XOR ciphertext with key)
        byte[] recovered = xor(ct, key);

        System.out.println("Plaintext: " + plaintext);
        System.out.println("Key (hex): " + toHex(key));
        System.out.println("Ciphertext (hex): " + toHex(ct));
        System.out.println("Key (Base64): " + Base64.getEncoder().encodeToString(key));
        System.out.println("Ciphertext (Base64): " + Base64.getEncoder().encodeToString(ct));
        System.out.println("Decrypted: " + new String(recovered));
    }
}
