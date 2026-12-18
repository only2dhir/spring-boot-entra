package example.auth;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;

import org.springframework.security.oauth2.core.AuthorizationGrantType;

@Configuration(proxyBeanMethods = false)
class JwtConfiguration {
    @Bean
    AuthorizationServerSettings authorizationServerSettings(AuthProperties properties) {
        return AuthorizationServerSettings.builder().issuer(properties.issuer().toString()).build();
    }

    @Bean
    JWKSource<SecurityContext> signingKeys(AuthProperties properties) throws Exception {
        try (InputStream input = properties.signingJwk().getInputStream()) {
            RSAKey key = RSAKey.parse(new String(input.readAllBytes(), StandardCharsets.UTF_8));
            if (!key.isPrivate() || key.size() < 2048 || key.getKeyID() == null || key.getKeyID().isBlank()) {
                throw new IllegalArgumentException("Use a private RSA JWK with a key ID and at least 2048 bits");
            }
            RSAKey signingKey = new RSAKey.Builder(key).algorithm(JWSAlgorithm.RS256).keyUse(KeyUse.SIGNATURE).build();
            return new ImmutableJWKSet<>(new JWKSet(signingKey));
        }
    }

    @Bean
    JwtDecoder jwtDecoder(JWKSource<SecurityContext> keys, AuthProperties properties) {
        var decoder = NimbusJwtDecoder.withJwkSource(keys).jwsAlgorithm(SignatureAlgorithm.RS256).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(properties.issuer().toString()));
        return decoder;
    }

    @Bean
    OAuth2TokenCustomizer<JwtEncodingContext> accessTokenAudience(ClientAudiences audiences) {
        return context -> {
            var client = context.getRegisteredClient();
            if (OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
                String audience = audiences.find(client.getId());
                if (audience == null) {
                    throw new OAuth2AuthenticationException(new OAuth2Error("server_error",
                            "Client audience is not configured", null));
                }
                context.getClaims().audience(new ArrayList<>(List.of(audience)))
                        .claim("client_id", client.getClientId())
                        .claim("token_use", "access");
                if (client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)) {
                    var roles = new ArrayList<String>();
                    context.getPrincipal().getAuthorities().stream()
                            .filter(SimpleGrantedAuthority.class::isInstance)
                            .map(GrantedAuthority::getAuthority).sorted().forEach(roles::add);
                    context.getClaims().claim("roles", roles);
                }
            }
        };
    }
}
