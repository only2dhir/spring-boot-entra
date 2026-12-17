package example.auth;

import java.io.IOException;
import java.io.Serializable;
import java.util.UUID;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

final class BrowserAudit extends OncePerRequestFilter {
    private static final String RESUME_QUERY = BrowserAudit.class.getName() + ".query";
    private static final PathPatternRequestMatcher AUTHORIZE_PATH =
            PathPatternRequestMatcher.withDefaults().matcher("/oauth2/authorize");
    private final AuditLog audit;
    private final RegisteredClientRepository clients;

    BrowserAudit(AuditLog audit, RegisteredClientRepository clients) {
        this.audit = audit;
        this.clients = clients;
    }

    private record PendingAuthorization(AuditLog.Attempt attempt, String query) implements Serializable {}

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        if (AUTHORIZE_PATH.matches(request)) {
            String clientId = request.getParameter("client_id");
            var client = clientId == null ? null : clients.findByClientId(clientId);
            String redirect = request.getParameter("redirect_uri");
            // This identifies the requested destination, even before the user is authenticated.
            String source = client != null && redirect != null && client.getRedirectUris().contains(redirect)
                    ? client.getClientId() : null;
            var attempt = new AuditLog.Attempt(UUID.randomUUID(), source);
            request.setAttribute(AuditLog.ATTEMPT_ATTRIBUTE, attempt);
            audit.browser(attempt, "authorization_request", "received", null, null);
        }
        chain.doFilter(request, response);
    }

    static HttpSessionRequestCache requestCache() {
        return new HttpSessionRequestCache() {
            @Override
            public void saveRequest(HttpServletRequest request, HttpServletResponse response) {
                if ("GET".equals(request.getMethod())
                        && request.getAttribute(AuditLog.ATTEMPT_ATTRIBUTE) instanceof AuditLog.Attempt attempt
                        && attempt.clientId() != null) {
                    request.getSession().setAttribute(AuditLog.ATTEMPT_ATTRIBUTE,
                            new PendingAuthorization(attempt, request.getQueryString()));
                }
            }
        };
    }

    static AuthorizationRequestRepository<OAuth2AuthorizationRequest> upstreamRequests(AuditLog audit) {
        var delegate = new HttpSessionOAuth2AuthorizationRequestRepository();
        return new AuthorizationRequestRepository<>() {
            @Override
            public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {
                return delegate.loadAuthorizationRequest(request);
            }

            @Override
            public void saveAuthorizationRequest(OAuth2AuthorizationRequest authorizationRequest,
                    HttpServletRequest request, HttpServletResponse response) {
                if (authorizationRequest == null) {
                    removeAuthorizationRequest(request, response);
                    return;
                }
                var session = request.getSession(false);
                var pending = session == null ? null : session.getAttribute(AuditLog.ATTEMPT_ATTRIBUTE);
                if (session != null) {
                    session.removeAttribute(AuditLog.ATTEMPT_ATTRIBUTE);
                }
                var downstream = pending instanceof PendingAuthorization source ? source : null;
                AuditLog.Attempt attempt = downstream == null
                        ? new AuditLog.Attempt(UUID.randomUUID(), null) : downstream.attempt();
                audit.browser(attempt, "entra_login", "started", null, null);
                delegate.saveAuthorizationRequest(OAuth2AuthorizationRequest.from(authorizationRequest)
                        .attributes(attributes -> {
                            attributes.put("audit_id", attempt.id().toString());
                            if (downstream != null) {
                                attributes.put("audit_client", attempt.clientId());
                                attributes.put(RESUME_QUERY, downstream.query());
                            }
                        }).build(), request, response);
            }

            @Override
            public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request,
                    HttpServletResponse response) {
                var authorizationRequest = delegate.removeAuthorizationRequest(request, response);
                if (authorizationRequest != null) {
                    String id = authorizationRequest.getAttribute("audit_id");
                    request.setAttribute(AuditLog.ATTEMPT_ATTRIBUTE, new AuditLog.Attempt(UUID.fromString(id),
                            authorizationRequest.getAttribute("audit_client")));
                    request.setAttribute(RESUME_QUERY, authorizationRequest.getAttribute(RESUME_QUERY));
                }
                return authorizationRequest;
            }
        };
    }

    static AuditLog.Attempt callback(HttpServletRequest request) {
        return request.getAttribute(AuditLog.ATTEMPT_ATTRIBUTE) instanceof AuditLog.Attempt attempt
                ? attempt : new AuditLog.Attempt(UUID.randomUUID(), null);
    }

    static String resumeQuery(HttpServletRequest request) {
        return (String) request.getAttribute(RESUME_QUERY);
    }
}
