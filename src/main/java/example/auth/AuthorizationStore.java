package example.auth;

import java.time.Duration;
import java.util.HashSet;

import org.springframework.boot.sql.init.dependency.DependsOnDatabaseInitialization;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

@Configuration(proxyBeanMethods = false)
class AuthorizationStore {
    @Bean
    @DependsOnDatabaseInitialization
    RegisteredClientRepository registeredClients(JdbcOperations jdbc, AuthProperties properties) {
        var repository = new JdbcRegisteredClientRepository(jdbc);
        properties.clients().forEach((id, config) -> register(repository, id, config));
        return new RegisteredClientRepository() {
            @Override
            public void save(RegisteredClient client) {
                if (!properties.clients().containsKey(client.getId()) || !client.getId().equals(client.getClientId())) {
                    throw new IllegalArgumentException("Unknown configured client");
                }
                repository.save(client);
            }

            @Override
            public RegisteredClient findById(String id) {
                return properties.clients().containsKey(id) ? repository.findById(id) : null;
            }

            @Override
            public RegisteredClient findByClientId(String clientId) {
                return properties.clients().containsKey(clientId) ? repository.findByClientId(clientId) : null;
            }
        };
    }

    private void register(JdbcRegisteredClientRepository repository, String id, AuthProperties.Client config) {
        if (!id.matches("[A-Za-z0-9._-]{1,100}")) {
            throw new IllegalArgumentException("Invalid OAuth client ID: " + id);
        }
        RegisteredClient existing = repository.findById(id);
        var scopes = new HashSet<>(config.scopes());
        var client = RegisteredClient.withId(id)
                .clientId(id)
                .clientSecret(config.secretHash())
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .tokenSettings(TokenSettings.builder()
                        .accessTokenFormat(OAuth2TokenFormat.SELF_CONTAINED)
                        .accessTokenTimeToLive(Duration.ofMinutes(5))
                        .authorizationCodeTimeToLive(Duration.ofMinutes(2))
                        .build());
        if (existing != null) {
            client.clientIdIssuedAt(existing.getClientIdIssuedAt());
        }
        switch (config.kind()) {
            case WEB -> {
                scopes.add(OidcScopes.OPENID);
                client.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                        .redirectUri(config.redirectUri().toString())
                        .clientSettings(ClientSettings.builder().requireProofKey(true).build());
            }
            case PARTNER -> client.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS);
            case INTROSPECTOR -> client.authorizationGrantType(
                    new AuthorizationGrantType("urn:central-auth:introspection-only"));
        }
        client.scopes(allowed -> allowed.addAll(scopes));
        RegisteredClient registration = client.build();
        try {
            repository.save(registration);
        } catch (DuplicateKeyException concurrentInsert) {
            if (repository.findById(id) == null) {
                throw concurrentInsert;
            }
            repository.save(registration);
        }
    }

    @Bean
    OAuth2AuthorizationService authorizations(JdbcOperations jdbc, RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationService(jdbc, clients);
    }

    @Bean
    OAuth2AuthorizationConsentService consents(JdbcOperations jdbc, RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationConsentService(jdbc, clients);
    }
}
