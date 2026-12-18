import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.UUID;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

class Provision {
    public static void main(String[] args) throws Exception {
        if (args.length == 2 && args[0].equals("jwk")) {
            var key = new RSAKeyGenerator(3072)
                    .keyID(UUID.randomUUID().toString()).keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256).generate();
            Files.writeString(Path.of(args[1]), key.toJSONString(), StandardOpenOption.CREATE_NEW);
        } else if (args.length == 1 && args[0].equals("hash") && System.console() != null) {
            char[] secret = System.console().readPassword("Client secret: ");
            try {
                if (secret == null || !new String(secret).matches("[A-Za-z0-9_-]{32,72}")) {
                    throw new IllegalArgumentException("Use a random 32–72 character base64url secret");
                }
                System.out.println("{bcrypt}" + new BCryptPasswordEncoder(12).encode(new String(secret)));
            } finally {
                if (secret != null) {
                    Arrays.fill(secret, '\0');
                }
            }
        } else {
            throw new IllegalArgumentException("Use jwk <new-file> or hash in an interactive terminal");
        }
    }
}
