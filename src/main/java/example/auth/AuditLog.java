package example.auth;

import java.io.Serializable;
import java.io.IOException;
import java.util.Arrays;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
class AuditLog {
    static final String ATTEMPT_ATTRIBUTE = AuditLog.class.getName() + ".attempt";
    private static final String TOKEN_CLIENT = AuditLog.class.getName() + ".client";

    private final JdbcOperations jdbc;
    private final AuthProperties properties;

    AuditLog(JdbcOperations jdbc, AuthProperties properties) {
        this.jdbc = jdbc;
        this.properties = properties;
    }

    record Attempt(UUID id, String clientId) implements Serializable {}

    void token(HttpServletRequest request, Authentication authentication, String outcome, String error,
            String subject, Set<String> grantedScopes) {
        String clientId = authentication instanceof OAuth2ClientAuthenticationToken client
                && client.isAuthenticated() ? client.getRegisteredClient().getClientId() : null;
        String grant = request.getParameter("grant_type");
        String scopes = grantedScopes == null ? null : grantedScopes.stream().sorted().collect(Collectors.joining(" "));
        if (scopes == null && clientId != null && request.getParameter("scope") != null) {
            var allowed = properties.clients().get(clientId).scopes();
            scopes = Arrays.stream(request.getParameter("scope").split(" "))
                    .filter(scope -> allowed.contains(scope) || scope.equals("openid"))
                    .distinct().sorted().collect(Collectors.joining(" "));
        }
        write(new Attempt(UUID.randomUUID(), clientId), "token", outcome, null, subject,
                grant != null && Set.of("authorization_code", "client_credentials").contains(grant) ? grant : null,
                scopes, error);
    }

    void browser(Attempt attempt, String event, String outcome, String subject, String error) {
        write(attempt, event, outcome, "entra", subject, "authorization_code", null, error);
    }

    private void write(Attempt attempt, String event, String outcome, String provider, String subject,
            String grant, String scopes, String error) {
        jdbc.update("""
                INSERT INTO auth_audit_event
                    (correlation_id, event_type, outcome, client_id, provider, subject, grant_type, scopes, error_code)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, attempt.id(), event, outcome, attempt.clientId(), provider, subject, grant, scopes, error);
    }

    static OncePerRequestFilter captureTokenClient(RequestMatcher tokenPath) {
        return new OncePerRequestFilter() {
            @Override
            protected boolean shouldNotFilter(HttpServletRequest request) {
                return !tokenPath.matches(request);
            }

            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                    throws ServletException, IOException {
                request.setAttribute(TOKEN_CLIENT, SecurityContextHolder.getContext().getAuthentication());
                chain.doFilter(request, response);
            }
        };
    }

    static Authentication tokenClient(HttpServletRequest request) {
        return (Authentication) request.getAttribute(TOKEN_CLIENT);
    }

    static String errorCode(Exception error) {
        if (error instanceof OAuth2AuthenticationException oauth) {
            String code = oauth.getError().getErrorCode();
            if (Set.of("invalid_client", "invalid_request", "invalid_grant", "invalid_scope", "unauthorized_client",
                    "unsupported_grant_type", "access_denied", "authorization_request_not_found",
                    "invalid_state_parameter", "invalid_token_response", "server_error").contains(code)) {
                return code;
            }
        }
        return "authentication_error";
    }
}
