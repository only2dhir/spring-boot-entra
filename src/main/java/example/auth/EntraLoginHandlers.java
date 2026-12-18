package example.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

import java.io.IOException;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

@Component
class EntraLoginHandlers {
    private final HttpSessionSecurityContextRepository sessions = new HttpSessionSecurityContextRepository();
    private final AuthProperties properties;
    private final UserRolesClient userRoles;
    private final AuditLog audit;
    private final ObjectProvider<BrowserTokenHandoff> browserHandoff;

    EntraLoginHandlers(AuthProperties properties, UserRolesClient userRoles, AuditLog audit,
            ObjectProvider<BrowserTokenHandoff> browserHandoff) {
        this.properties = properties;
        this.userRoles = userRoles;
        this.audit = audit;
        this.browserHandoff = browserHandoff;
    }

    void success(HttpServletRequest request, HttpServletResponse response, Authentication authentication) throws IOException {
        OidcUser user = (OidcUser) authentication.getPrincipal();
        String subject = subject(user);
        String query = BrowserAudit.resumeQuery(request);
        if (query == null) {
            audit.browser(BrowserAudit.callback(request), "entra_login", "failure",
                    subject, "missing_authorization_request");
            rejectLogin(request, response);
            return;
        }
        String oid = user.getIdToken().getClaimAsString("oid");
        if (oid == null || !oid.matches("[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")) {
            audit.browser(BrowserAudit.callback(request), "entra_login", "failure",
                    subject, "missing_user_object_id");
            rejectLogin(request, response);
            return;
        }
        List<String> roles;
        try {
            roles = userRoles.roles(UUID.fromString(oid));
        } catch (UserRolesClient.LookupFailed error) {
            audit.browser(BrowserAudit.callback(request), "entra_login", "failure",
                    subject, "user_roles_lookup_failed");
            rejectLogin(request, response);
            return;
        }
        audit.browser(BrowserAudit.callback(request), "entra_login", "success", subject, null);
        Instant authenticationTime = user.getAuthenticatedAt();
        var localIdentity = authenticatedIdentity(subject,
                authenticationTime == null ? Instant.now() : authenticationTime, roles);
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(localIdentity);
        SecurityContextHolder.setContext(context);
        sessions.saveContext(context, request, response);
        response.sendRedirect(properties.issuer() + "/oauth2/authorize?" + query);
    }

    void failure(HttpServletRequest request, HttpServletResponse response, AuthenticationException error) throws IOException {
        audit.browser(BrowserAudit.callback(request), "entra_login", "failure", null, AuditLog.errorCode(error));
        rejectLogin(request, response);
    }

    private void rejectLogin(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var handoff = browserHandoff.getIfAvailable();
        if (handoff != null && handoff.handles(BrowserAudit.callback(request).clientId())) {
            handoff.redirectFailure(response);
            return;
        }
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("text/plain;charset=UTF-8");
        response.getWriter().write("Microsoft Entra sign-in could not be completed");
    }

    private String subject(OidcUser user) {
        try {
            byte[] identity = (user.getIssuer() + "\n" + user.getSubject()).getBytes(StandardCharsets.UTF_8);
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(identity));
        } catch (java.security.NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
    }

    static UsernamePasswordAuthenticationToken authenticatedIdentity(String subject, Instant authenticationTime,
            List<String> roles) {
        List<GrantedAuthority> authorities = new ArrayList<>();
        roles.forEach(role -> authorities.add(new SimpleGrantedAuthority(role)));
        authorities.add(FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY)
                .issuedAt(authenticationTime).build());
        return UsernamePasswordAuthenticationToken.authenticated(subject, null, authorities);
    }

}
