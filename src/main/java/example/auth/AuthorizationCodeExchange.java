package example.auth;

import java.util.List;

import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Component
final class AuthorizationCodeExchange {
    private final JdbcOperations jdbc;
    private final TransactionTemplate transaction;

    AuthorizationCodeExchange(JdbcOperations jdbc, PlatformTransactionManager manager) {
        this.jdbc = jdbc;
        this.transaction = new TransactionTemplate(manager);
    }

    void serializeRedemption(List<AuthenticationProvider> providers) {
        providers.replaceAll(provider -> provider instanceof OAuth2AuthorizationCodeAuthenticationProvider
                ? lockingProvider(provider) : provider);
    }

    private AuthenticationProvider lockingProvider(AuthenticationProvider delegate) {
        return new AuthenticationProvider() {
            @Override
            public Authentication authenticate(Authentication authentication) {
                var request = (OAuth2AuthorizationCodeAuthenticationToken) authentication;
                Result result = transaction.execute(status -> {
                    jdbc.queryForList("SELECT id FROM oauth2_authorization WHERE authorization_code_value = ? FOR UPDATE",
                            String.class, request.getCode());
                    try {
                        return new Result(delegate.authenticate(request), null);
                    } catch (OAuth2AuthenticationException error) {
                        // The default provider invalidates previously issued tokens when it detects replay.
                        return new Result(null, error);
                    }
                });
                if (result.error() != null) {
                    throw result.error();
                }
                return result.authentication();
            }

            @Override
            public boolean supports(Class<?> authenticationType) {
                return delegate.supports(authenticationType);
            }
        };
    }

    private record Result(Authentication authentication, OAuth2AuthenticationException error) {}
}
