package example.auth;

import java.net.URI;
import java.time.Duration;
import java.util.Set;
import java.util.UUID;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/admin/oauth2/clients")
class ClientRegistrationAdmin {
    static final AuthorizationGrantType INTROSPECTION_ONLY =
            new AuthorizationGrantType("urn:central-auth:introspection-only");

    private final JdbcOperations jdbc;
    private final RegisteredClientRepository clients;
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);

    ClientRegistrationAdmin(JdbcOperations jdbc, RegisteredClientRepository clients) {
        this.jdbc = jdbc;
        this.clients = clients;
    }

    enum Kind { PARTNER, WEB, INTROSPECTOR }

    record Registration(String clientId, String clientSecret, Kind kind, String audience, URI redirectUri) {}

    record Registered(String clientId, Kind kind, String audience, Set<String> scopes) {}

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    Registered register(@RequestBody Registration input) {
        Kind kind = input.kind() == null ? Kind.PARTNER : input.kind();
        validate(input, kind);
        if (clients.findByClientId(input.clientId()) != null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Client ID already exists");
        }
        String id = UUID.randomUUID().toString();
        var registration = RegisteredClient.withId(id)
                .clientId(input.clientId())
                .clientSecret("{bcrypt}" + encoder.encode(input.clientSecret()))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .tokenSettings(TokenSettings.builder().accessTokenFormat(OAuth2TokenFormat.SELF_CONTAINED)
                        .accessTokenTimeToLive(Duration.ofMinutes(5))
                        .authorizationCodeTimeToLive(Duration.ofMinutes(2)).build());
        if (kind != Kind.INTROSPECTOR) {
            registration.scope("read").scope("write");
        }
        switch (kind) {
            case PARTNER -> registration.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS);
            case WEB -> registration.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .scope("openid").redirectUri(input.redirectUri().toString())
                    .clientSettings(ClientSettings.builder().requireProofKey(true).build());
            case INTROSPECTOR -> registration.authorizationGrantType(INTROSPECTION_ONLY);
        }
        RegisteredClient client = registration.build();
        try {
            clients.save(client);
            jdbc.update("INSERT INTO oauth2_client_audience (registered_client_id, audience) VALUES (?, ?)",
                    id, input.audience());
        } catch (DuplicateKeyException duplicate) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Client ID already exists");
        }
        return new Registered(client.getClientId(), kind, input.audience(), client.getScopes());
    }

    private void validate(Registration input, Kind kind) {
        if (input.clientId() == null || !input.clientId().matches("[A-Za-z0-9._-]{1,100}")
                || input.clientSecret() == null || !input.clientSecret().matches("[A-Za-z0-9_-]{32,72}")
                || input.audience() == null || !input.audience().matches("[A-Za-z0-9._:/-]{1,150}")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid client ID, secret or audience");
        }
        if (kind == Kind.WEB) {
            try {
                AuthProperties.requireWebUri(input.redirectUri());
            } catch (IllegalArgumentException invalid) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid web redirect URI");
            }
            if (input.redirectUri().getRawFragment() != null || input.redirectUri().toString().contains(",")
                    || input.redirectUri().toString().length() > 1000) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid web redirect URI");
            }
        } else if (input.redirectUri() != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Redirect URI applies to web clients");
        }
    }
}
