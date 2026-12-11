package securevault.client;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.util.Base64;
import securevault.client.security.LocalPrivateKeySigner;
import securevault.common.crypto.RsaCryptoUtil;
import securevault.common.security.ReadOnceChars;

/**
 * Verifies ephemeral local RSA private-key signing and Read-Once memory wiping.
 */
public final class LocalPrivateKeySignerTest {

    private LocalPrivateKeySignerTest() {
    }

    public static void main(String[] args) throws Exception {
        KeyPair kp = RsaCryptoUtil.generateKeyPair();
        File tmpDer = Files.createTempFile("sv_operator_test_", ".der").toFile();
        tmpDer.deleteOnExit();
        Files.write(tmpDer.toPath(), kp.getPrivate().getEncoded());

        byte[] canonical = "ORD-2026-000101|25400.75|Proveedora|Pago|nonce-1|1765392000000|abc".getBytes(StandardCharsets.UTF_8);
        ReadOnceChars dummyPass = new ReadOnceChars("unused".toCharArray());

        String sigB64 = LocalPrivateKeySigner.signBase64AndWipe(tmpDer, dummyPass, canonical);
        if (!dummyPass.isConsumed()) {
            throw new AssertionError("ReadOnceChars container must be wiped after signing.");
        }

        boolean verified = RsaCryptoUtil.verifySha256WithRsa(
                kp.getPublic(), canonical, Base64.getDecoder().decode(sigB64)
        );
        if (!verified) {
            throw new AssertionError("Signature produced by LocalPrivateKeySigner must verify with public key.");
        }
        tmpDer.delete();
        System.out.println("[TEST OK] LocalPrivateKeySignerTest (firma SHA256withRSA + wipe de memoria) paso.");
    }
}
