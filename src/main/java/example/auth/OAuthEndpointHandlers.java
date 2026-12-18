package example.auth;

import java.io.IOException;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenIntrospection;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.http.converter.OAuth2TokenIntrospectionHttpMessageConverter;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2AccessTokenResponseAuthenticationSuccessHandler;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2ErrorAuthenticationFailureHandler;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.stereotype.Component;

@Component
class OAuthEndpointHandlers {
    private final AuditLog audit;
    private final OAuth2AuthorizationService authorizations;
    private final ClientAudiences audiences;
    private final JwtDecoder decoder;
    private final OAuth2AccessTokenResponseAuthenticationSuccessHandler tokenResponse =
            new OAuth2AccessTokenResponseAuthenticationSuccessHandler();
    private final OAuth2ErrorAuthenticationFailureHandler errors = new OAuth2ErrorAuthenticationFailureHandler();
    private final OAuth2ErrorHttpMessageConverter oauthErrors = new OAuth2ErrorHttpMessageConverter();
    private final OAuth2TokenIntrospectionHttpMessageConverter introspection =
            new OAuth2TokenIntrospectionHttpMessageConverter();

    OAuthEndpointHandlers(AuditLog audit, OAuth2AuthorizationService authorizations,
            ClientAudiences audiences, JwtDecoder decoder) {
        this.audit = audit;
        this.authorizations = authorizations;
        this.audiences = audiences;
        this.decoder = decoder;
    }

    void tokenSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication)
            throws IOException, ServletException {
        var result = (OAuth2AccessTokenAuthenticationToken) authentication;
        var accessToken = result.getAccessToken();
        String subject = null;
        if ("authorization_code".equals(request.getParameter("grant_type"))) {
            var authorization = authorizations.findByToken(accessToken.getTokenValue(), OAuth2TokenType.ACCESS_TOKEN);
            if (authorization != null) {
                subject = authorization.getPrincipalName();
            }
        }
        audit.token(request, (Authentication) result.getPrincipal(), "success", null, subject, accessToken.getScopes());
        tokenResponse.onAuthenticationSuccess(request, response, authentication);
    }

    void tokenFailure(HttpServletRequest request, HttpServletResponse response, AuthenticationException error)
            throws IOException, ServletException {
        audit.token(request, AuditLog.tokenClient(request), "failure", AuditLog.errorCode(error), null, null);
        errors.onAuthenticationFailure(request, response, error);
    }

    void clientFailure(HttpServletRequest request, HttpServletResponse response, AuthenticationException error)
            throws IOException, ServletException {
        String code = AuditLog.errorCode(error);
        if (PathPatternRequestMatcher.withDefaults().matcher("/oauth2/token").matches(request)) {
            audit.token(request, null, "failure", code, null, null);
        }
        if ("invalid_client".equals(code) && request.getHeader("Authorization") != null) {
            invalidClient(response);
            return;
        }
        errors.onAuthenticationFailure(request, response, error);
    }

    void missingClient(HttpServletRequest request, HttpServletResponse response, AuthenticationException error)
            throws IOException {
        audit.token(request, null, "failure", "invalid_client", null, null);
        invalidClient(response);
    }

    private void invalidClient(HttpServletResponse response) throws IOException {
        response.setHeader("WWW-Authenticate", "Basic realm=\"central-auth\"");
        response.setHeader("Cache-Control", "no-store");
        var output = new ServletServerHttpResponse(response);
        output.setStatusCode(HttpStatus.UNAUTHORIZED);
        oauthErrors.write(new OAuth2Error("invalid_client"), MediaType.APPLICATION_JSON, output);
    }

    void introspect(HttpServletRequest request, HttpServletResponse response, Authentication authentication)
            throws IOException {
        var result = (OAuth2TokenIntrospectionAuthenticationToken) authentication;
        var caller = (OAuth2ClientAuthenticationToken) result.getPrincipal();
        var registration = caller.getRegisteredClient();
        if (!registration.getAuthorizationGrantTypes().contains(ClientRegistrationAdmin.INTROSPECTION_ONLY)) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        String audience = audiences.find(registration.getId());
        var claims = result.getTokenClaims();
        if (audience == null || !claims.isActive() || !"Bearer".equalsIgnoreCase(claims.getTokenType())
                || claims.getAudience() == null || !claims.getAudience().contains(audience)
                || !validAccessJwt(result.getToken())) {
            claims = OAuth2TokenIntrospection.builder(false).build();
        }
        response.setHeader("Cache-Control", "no-store");
        introspection.write(claims, MediaType.APPLICATION_JSON, new ServletServerHttpResponse(response));
    }

    private boolean validAccessJwt(String token) {
        try {
            return "access".equals(decoder.decode(token).getClaimAsString("token_use"));
        } catch (JwtException invalid) {
            return false;
        }
    }
}
