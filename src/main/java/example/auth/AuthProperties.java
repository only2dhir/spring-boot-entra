package example.auth;

import java.net.URI;
import java.util.Map;
import java.util.Set;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.io.Resource;

@ConfigurationProperties("auth")
record AuthProperties(URI issuer, Resource signingJwk, Map<String, Client> clients) {
    AuthProperties {
        requireWebUri(issuer);
        if (issuer.getRawQuery() != null || issuer.getRawFragment() != null || issuer.toString().endsWith("/")) {
            throw new IllegalArgumentException("The issuer must have no query, fragment or trailing slash");
        }
        if (signingJwk == null) {
            throw new IllegalArgumentException("Configure an RSA signing JWK");
        }
        clients = clients == null ? Map.of() : Map.copyOf(clients);
    }

    enum Kind { WEB, PARTNER, INTROSPECTOR }

    record Client(Kind kind, String secretHash, URI redirectUri, String audience, Set<String> scopes) {
        Client {
            if (kind == null || secretHash == null
                    || !secretHash.matches("\\{bcrypt}[\\$]2[aby][\\$]\\d{2}[\\$][./A-Za-z0-9]{53}")) {
                throw new IllegalArgumentException("Each client needs a kind and a {bcrypt} secret hash");
            }
            scopes = scopes == null ? Set.of() : Set.copyOf(scopes);
            if (scopes.stream().anyMatch(scope -> !scope.matches("[A-Za-z0-9._:-]{1,100}") || scope.equals("openid"))
                    || String.join(",", scopes).length() > 900) {
                throw new IllegalArgumentException("Invalid client scopes. The web client receives openid automatically");
            }
            if (kind == Kind.WEB) {
                requireWebUri(redirectUri);
                if (redirectUri.getRawFragment() != null || redirectUri.toString().contains(",")) {
                    throw new IllegalArgumentException("Invalid redirect URI");
                }
            } else if (redirectUri != null) {
                throw new IllegalArgumentException("Only web clients can register a redirect URI");
            }
            boolean needsAudience = kind != Kind.WEB || !scopes.isEmpty();
            if ((needsAudience && audience == null)
                    || (audience != null && !audience.matches("[A-Za-z0-9._:/-]{1,150}"))
                    || (kind == Kind.PARTNER && scopes.isEmpty())
                    || (kind == Kind.INTROSPECTOR && !scopes.isEmpty())) {
                throw new IllegalArgumentException("Invalid audience or API scopes for client kind " + kind);
            }
        }
    }

    private static void requireWebUri(URI uri) {
        if (uri == null || uri.getHost() == null || uri.getUserInfo() != null
                || !("https".equals(uri.getScheme())
                || ("http".equals(uri.getScheme())
                && Set.of("localhost", "127.0.0.1", "[::1]").contains(uri.getHost())))) {
            throw new IllegalArgumentException("Use HTTPS or HTTP on a loopback host");
        }
    }
}
