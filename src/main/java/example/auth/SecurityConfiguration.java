package example.auth;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import com.azure.spring.cloud.autoconfigure.implementation.aad.security.AadWebApplicationHttpSecurityConfigurer;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenIntrospection;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.http.converter.OAuth2TokenIntrospectionHttpMessageConverter;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2AccessTokenResponseAuthenticationSuccessHandler;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2ErrorAuthenticationFailureHandler;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationConverter;
import org.springframework.session.web.http.DefaultCookieSerializer;

@Configuration(proxyBeanMethods = false)
class SecurityConfiguration {
    static final String ENTRA_LOGIN = "/oauth2/authorization/azure";
    static final String ENTRA_CALLBACK = "/login/oauth2/code/";

    @Bean
    HttpSessionRequestCache requestCache() {
        return BrowserAudit.requestCache();
    }

    @Bean
    DefaultCookieSerializer sessionCookie(@Value("${server.servlet.session.cookie.secure:true}") boolean secure) {
        var cookie = new DefaultCookieSerializer();
        cookie.setUseSecureCookie(secure);
        cookie.setUseHttpOnlyCookie(true);
        cookie.setSameSite("Lax");
        return cookie;
    }

    @Bean
    @Order(1)
    SecurityFilterChain authorizationServer(HttpSecurity http, AuditLog audit, AuthProperties properties,
            RegisteredClientRepository clients, OAuth2AuthorizationService authorizations,
            HttpSessionRequestCache requestCache, AuthorizationCodeExchange codeExchange, JwtDecoder decoder) throws Exception {
        var paths = PathPatternRequestMatcher.withDefaults();
        var tokenPath = paths.matcher("/oauth2/token");
        var userInfoPath = paths.matcher("/userinfo");
        var bearerTokens = new BearerTokenAuthenticationConverter();
        var tokenSuccess = new OAuth2AccessTokenResponseAuthenticationSuccessHandler();
        var failure = new OAuth2ErrorAuthenticationFailureHandler();
        var oauthErrors = new OAuth2ErrorHttpMessageConverter();
        var introspectionConverter = new OAuth2TokenIntrospectionHttpMessageConverter();
        http.oauth2AuthorizationServer(server -> {
            http.securityMatcher(server.getEndpointsMatcher());
            server.oidc(Customizer.withDefaults())
                    .clientAuthentication(client -> client.errorResponseHandler((request, response, error) -> {
                        if (tokenPath.matches(request)) {
                            audit.token(request, null, "failure", AuditLog.errorCode(error), null, null);
                        }
                        if (error instanceof OAuth2AuthenticationException oauth
                                && "invalid_client".equals(oauth.getError().getErrorCode())
                                && request.getHeader("Authorization") != null) {
                            invalidClient(response, oauthErrors);
                            return;
                        }
                        failure.onAuthenticationFailure(request, response, error);
                    }))
                    .tokenEndpoint(token -> token
                            .authenticationProviders(codeExchange::serializeRedemption)
                            .accessTokenResponseHandler((request, response, authentication) -> {
                                var result = (OAuth2AccessTokenAuthenticationToken) authentication;
                                var accessToken = result.getAccessToken();
                                String subject = null;
                                if ("authorization_code".equals(request.getParameter("grant_type"))) {
                                    var authorization = authorizations.findByToken(accessToken.getTokenValue(), OAuth2TokenType.ACCESS_TOKEN);
                                    if (authorization != null) {
                                        subject = authorization.getPrincipalName();
                                    }
                                }
                                audit.token(request, (OAuth2ClientAuthenticationToken) result.getPrincipal(),
                                        "success", null, subject, accessToken.getScopes());
                                tokenSuccess.onAuthenticationSuccess(request, response, authentication);
                            })
                            .errorResponseHandler((request, response, error) -> {
                                audit.token(request, AuditLog.tokenClient(request), "failure",
                                        AuditLog.errorCode(error), null, null);
                                failure.onAuthenticationFailure(request, response, error);
                            }))
                    .tokenIntrospectionEndpoint(endpoint -> endpoint.introspectionResponseHandler(
                            (request, response, authentication) -> {
                                var result = (OAuth2TokenIntrospectionAuthenticationToken) authentication;
                                var caller = (OAuth2ClientAuthenticationToken) result.getPrincipal();
                                var registration = properties.clients().get(caller.getRegisteredClient().getClientId());
                                if (registration == null || registration.kind() != AuthProperties.Kind.INTROSPECTOR) {
                                    response.sendError(HttpServletResponse.SC_FORBIDDEN);
                                    return;
                                }
                                var claims = result.getTokenClaims();
                                if (!canDisclose(claims, registration.audience(), properties)
                                        || !validAccessJwt(decoder, result.getToken())) {
                                    claims = OAuth2TokenIntrospection.builder(false).build();
                                }
                                response.setHeader("Cache-Control", "no-store");
                                introspectionConverter.write(claims, MediaType.APPLICATION_JSON,
                                        new ServletServerHttpResponse(response));
                            }));
        });
        http.authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                .oauth2ResourceServer(resource -> resource.authenticationConverter(request ->
                        userInfoPath.matches(request) ? bearerTokens.convert(request) : null))
                .requestCache(cache -> cache.requestCache(requestCache))
                .exceptionHandling(exceptions -> exceptions
                        .defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint(ENTRA_LOGIN), paths.matcher("/oauth2/authorize"))
                        .defaultAuthenticationEntryPointFor((request, response, error) -> {
                            audit.token(request, null, "failure", "invalid_client", null, null);
                            invalidClient(response, oauthErrors);
                        }, tokenPath))
                .addFilterAfter(new BrowserAudit(audit, clients), SecurityContextHolderFilter.class)
                .addFilterBefore(AuditLog.captureTokenClient(tokenPath), AuthorizationFilter.class);
        return http.build();
    }

    private void invalidClient(HttpServletResponse response, OAuth2ErrorHttpMessageConverter converter)
            throws java.io.IOException {
        response.setHeader("WWW-Authenticate", "Basic realm=\"central-auth\"");
        response.setHeader("Cache-Control", "no-store");
        var output = new ServletServerHttpResponse(response);
        output.setStatusCode(HttpStatus.UNAUTHORIZED);
        converter.write(new OAuth2Error("invalid_client"), MediaType.APPLICATION_JSON, output);
    }

    private boolean validAccessJwt(JwtDecoder decoder, String token) {
        try {
            return "access".equals(decoder.decode(token).getClaimAsString("token_use"));
        } catch (JwtException invalid) {
            return false;
        }
    }

    private boolean canDisclose(OAuth2TokenIntrospection claims, String audience, AuthProperties properties) {
        if (!claims.isActive() || !"Bearer".equalsIgnoreCase(claims.getTokenType())
                || claims.getAudience() == null || !claims.getAudience().contains(audience)) {
            return false;
        }
        var owner = properties.clients().get(claims.getClientId());
        return owner != null && audience.equals(owner.audience())
                && claims.getScopes().stream().allMatch(scope ->
                        owner.scopes().contains(scope) || (owner.kind() == AuthProperties.Kind.WEB && "openid".equals(scope)));
    }

    @Bean
    @Order(2)
    SecurityFilterChain entraLogin(HttpSecurity http, AuditLog audit, AuthProperties properties,
            HttpSessionRequestCache requestCache)
            throws Exception {
        var sessions = new HttpSessionSecurityContextRepository();
        http.authorizeHttpRequests(requests -> requests
                        .requestMatchers(ENTRA_LOGIN, ENTRA_CALLBACK).permitAll()
                        .anyRequest().denyAll())
                .securityContext(context -> context.securityContextRepository(new NullSecurityContextRepository()))
                .requestCache(cache -> cache.requestCache(requestCache))
                .with(AadWebApplicationHttpSecurityConfigurer.aadWebApplication(), Customizer.withDefaults())
                .oauth2Login(login -> login.loginProcessingUrl(ENTRA_CALLBACK)
                        .authorizationEndpoint(endpoint -> endpoint
                                .authorizationRequestRepository(BrowserAudit.upstreamRequests(audit)))
                        .successHandler((request, response, authentication) -> {
                            OidcUser user = (OidcUser) authentication.getPrincipal();
                            String subject = subject(user);
                            audit.browser(BrowserAudit.callback(request), "entra_login", "success", subject, null);
                            String query = BrowserAudit.resumeQuery(request);
                            if (query == null) {
                                response.sendError(HttpServletResponse.SC_BAD_REQUEST, "Start sign-in from your application");
                                return;
                            }
                            Instant authenticationTime = user.getAuthenticatedAt();
                            var localIdentity = authenticatedIdentity(subject,
                                    authenticationTime == null ? Instant.now() : authenticationTime);
                            var context = SecurityContextHolder.createEmptyContext();
                            context.setAuthentication(localIdentity);
                            SecurityContextHolder.setContext(context);
                            sessions.saveContext(context, request, response);
                            response.sendRedirect(properties.issuer() + "/oauth2/authorize?" + query);
                        })
                        .failureHandler((request, response, error) -> {
                            audit.browser(BrowserAudit.callback(request), "entra_login", "failure", null,
                                    AuditLog.errorCode(error));
                            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Microsoft Entra sign-in failed");
                        }));
        return http.build();
    }

    private String subject(OidcUser user) {
        try {
            byte[] identity = (user.getIssuer() + "\n" + user.getSubject()).getBytes(StandardCharsets.UTF_8);
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(identity));
        } catch (java.security.NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
    }

    static UsernamePasswordAuthenticationToken authenticatedIdentity(String subject, Instant authenticationTime) {
        return UsernamePasswordAuthenticationToken.authenticated(subject, null, List.of(
                new SimpleGrantedAuthority("ROLE_USER"),
                FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY)
                        .issuedAt(authenticationTime).build()));
    }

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
    OAuth2TokenCustomizer<JwtEncodingContext> accessTokenAudience(AuthProperties properties) {
        return context -> {
            var client = properties.clients().get(context.getRegisteredClient().getClientId());
            if (OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
                String audience = client.audience() == null ? properties.issuer() + "/userinfo" : client.audience();
                context.getClaims().audience(new ArrayList<>(List.of(audience)))
                        .claim("client_id", context.getRegisteredClient().getClientId())
                        .claim("token_use", "access");
            }
        };
    }
}
