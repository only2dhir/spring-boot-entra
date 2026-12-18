package example.auth;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@Configuration(proxyBeanMethods = false)
@RestController
@Conditional(BrowserTokenHandoff.HasClientId.class)
class BrowserTokenHandoff {
    private static final String LOGIN = "/browser/login";
    private static final String CALLBACK = "/browser/callback";
    private static final String TOKEN = "/browser/access-token";
    private static final String REGISTRATION = "central-browser";
    private final HttpSessionOAuth2AuthorizedClientRepository authorizedClients =
            new HttpSessionOAuth2AuthorizedClientRepository();
    private final InMemoryClientRegistrationRepository registrations;
    private final URI issuer;
    private final String clientId;

    BrowserTokenHandoff(AuthProperties properties, @Value("${auth.browser.client-id}") String clientId,
            @Value("${auth.browser.client-secret}") String clientSecret) {
        Assert.hasText(clientSecret, "Configure AUTH_BROWSER_CLIENT_SECRET for the browser handoff");
        this.issuer = properties.issuer();
        this.clientId = clientId;
        this.registrations = new InMemoryClientRegistrationRepository(ClientRegistration.withRegistrationId(REGISTRATION)
                .clientId(clientId)
                .clientSecret(clientSecret)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(issuer + CALLBACK)
                .scope("openid", "read")
                .issuerUri(issuer.toString())
                .authorizationUri(issuer + "/oauth2/authorize")
                .tokenUri(issuer + "/oauth2/token")
                .jwkSetUri(issuer + "/oauth2/jwks")
                .build());
    }

    @Bean
    @Order(0)
    SecurityFilterChain browserHandoff(HttpSecurity http) throws Exception {
        var resolver = new DefaultOAuth2AuthorizationRequestResolver(registrations, LOGIN);
        resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
        var browserContext = new HttpSessionSecurityContextRepository();
        browserContext.setSpringSecurityContextKey(BrowserTokenHandoff.class.getName() + ".context");
        return http.securityMatcher(LOGIN + "/" + REGISTRATION, CALLBACK, TOKEN)
                .securityContext(context -> context.securityContextRepository(browserContext))
                .requestCache(cache -> cache.disable())
                .authorizeHttpRequests(requests -> requests.requestMatchers(LOGIN + "/" + REGISTRATION, CALLBACK)
                        .permitAll().anyRequest().authenticated())
                .exceptionHandling(errors -> errors.authenticationEntryPoint(
                        (request, response, error) -> response.setStatus(HttpServletResponse.SC_UNAUTHORIZED)))
                .oauth2Login(login -> login.clientRegistrationRepository(registrations)
                        .authorizedClientRepository(authorizedClients)
                        .authorizationEndpoint(endpoint -> endpoint.authorizationRequestResolver(resolver)
                                .authorizationRequestRepository(new BrowserAuthorizationRequests()))
                        .redirectionEndpoint(endpoint -> endpoint.baseUri(CALLBACK))
                        .successHandler((request, response, authentication) ->
                                response.sendRedirect(issuer.resolve("/login-success").toString()))
                        .failureHandler((request, response, error) -> redirectFailure(response)))
                .build();
    }

    @GetMapping(TOKEN)
    ResponseEntity<Map<String, Object>> accessToken(Authentication authentication, HttpServletRequest request,
            @RequestHeader(value = "X-Token-Handoff", required = false) String handoff) {
        if (!"1".equals(handoff)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }
        var client = authorizedClients.loadAuthorizedClient(REGISTRATION, authentication, request);
        var token = client == null ? null : client.getAccessToken();
        var now = Instant.now();
        if (token == null || token.getExpiresAt() == null || !token.getExpiresAt().isAfter(now)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(Map.of("access_token", token.getTokenValue(), "token_type", "Bearer",
                        "expires_in", Duration.between(now, token.getExpiresAt()).toSeconds()));
    }

    boolean handles(String requestedClientId) {
        return clientId.equals(requestedClientId);
    }

    void redirectFailure(HttpServletResponse response) throws IOException {
        response.sendRedirect(issuer.resolve("/login-failure").toString());
    }

    static final class HasClientId implements Condition {
        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            return StringUtils.hasText(context.getEnvironment().getProperty("auth.browser.client-id"));
        }
    }

    // Entra's upstream request uses Spring's default session slot. Keep the downstream request separate.
    private static final class BrowserAuthorizationRequests
            implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {
        private static final String KEY = BrowserAuthorizationRequests.class.getName();

        @Override
        public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {
            var session = request.getSession(false);
            if (session != null && session.getAttribute(KEY) instanceof OAuth2AuthorizationRequest pending
                    && pending.getState().equals(request.getParameter("state"))) {
                return pending;
            }
            return null;
        }

        @Override
        public void saveAuthorizationRequest(OAuth2AuthorizationRequest pending, HttpServletRequest request,
                HttpServletResponse response) {
            if (pending == null) {
                removeAuthorizationRequest(request, response);
            } else {
                request.getSession().setAttribute(KEY, pending);
            }
        }

        @Override
        public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request,
                HttpServletResponse response) {
            var pending = loadAuthorizationRequest(request);
            if (pending != null) {
                request.getSession(false).removeAttribute(KEY);
            }
            return pending;
        }
    }
}
