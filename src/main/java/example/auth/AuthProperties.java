package example.auth;

import java.net.URI;
import java.util.Set;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.io.Resource;

@ConfigurationProperties("auth")
record AuthProperties(URI issuer, Resource signingJwk) {

    AuthProperties {
        requireWebUri(issuer);
        if (issuer.getRawQuery() != null || issuer.getRawFragment() != null || issuer.toString().endsWith("/")) {
            throw new IllegalArgumentException("The issuer must have no query, fragment or trailing slash");
        }
        if (signingJwk == null) {
            throw new IllegalArgumentException("Configure an RSA signing JWK");
        }
    }

    static void requireWebUri(URI uri) {
        if (uri == null || uri.getHost() == null || uri.getUserInfo() != null
                || !("https".equals(uri.getScheme())
                || ("http".equals(uri.getScheme())
                && Set.of("localhost", "127.0.0.1", "[::1]").contains(uri.getHost())))) {
            throw new IllegalArgumentException("Use HTTPS or HTTP on a loopback host");
        }
    }
}
