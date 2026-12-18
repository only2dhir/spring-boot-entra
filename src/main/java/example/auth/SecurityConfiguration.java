package example.auth;


import com.azure.spring.cloud.autoconfigure.implementation.aad.security.AadWebApplicationHttpSecurityConfigurer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationConverter;
import org.springframework.session.web.http.DefaultCookieSerializer;

import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;

@Configuration(proxyBeanMethods = false)
class SecurityConfiguration {
    static final String ENTRA_LOGIN = "/oauth2/authorization/azure";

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
    SecurityFilterChain registrationAdministration(HttpSecurity http,
            @Value("${auth.registration-admin-secret-hash:}") String secretHash) throws Exception {
        var users = new InMemoryUserDetailsManager();
        if (!secretHash.isBlank()) {
            users.createUser(User.withUsername("registration-admin").password(secretHash)
                    .roles("CLIENT_ADMIN").build());
        }
        return http.securityMatcher("/admin/oauth2/clients")
                .authenticationProvider(new DaoAuthenticationProvider(users))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.disable())
                .authorizeHttpRequests(requests -> requests.anyRequest().hasRole("CLIENT_ADMIN"))
                .httpBasic(Customizer.withDefaults())
                .build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain authorizationServer(HttpSecurity http, AuditLog audit,
            RegisteredClientRepository clients, HttpSessionRequestCache requestCache,
            AuthorizationCodeExchange codeExchange, OAuthEndpointHandlers handlers, AuthProperties properties)
            throws Exception {
        var paths = PathPatternRequestMatcher.withDefaults();
        var tokenPath = paths.matcher("/oauth2/token");
        var userInfoPath = paths.matcher("/userinfo");
        var bearerTokens = new BearerTokenAuthenticationConverter();
        http.oauth2AuthorizationServer(server -> {
            http.securityMatcher(server.getEndpointsMatcher());
            server.oidc(Customizer.withDefaults())
                    .clientAuthentication(client -> client.errorResponseHandler(handlers::clientFailure))
                    .tokenEndpoint(token -> token.authenticationProviders(codeExchange::serializeRedemption)
                            .accessTokenResponseHandler(handlers::tokenSuccess)
                            .errorResponseHandler(handlers::tokenFailure))
                    .tokenIntrospectionEndpoint(endpoint -> endpoint.introspectionResponseHandler(handlers::introspect));
        });
        return http.authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                .oauth2ResourceServer(resource -> resource.authenticationConverter(request ->
                        userInfoPath.matches(request) ? bearerTokens.convert(request) : null))
                .requestCache(cache -> cache.requestCache(requestCache))
                .exceptionHandling(exceptions -> exceptions
                        .defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint(properties.issuer() + ENTRA_LOGIN),
                                paths.matcher("/oauth2/authorize"))
                        .defaultAuthenticationEntryPointFor(handlers::missingClient, tokenPath))
                .addFilterAfter(new BrowserAudit(audit, clients), SecurityContextHolderFilter.class)
                .addFilterBefore(AuditLog.captureTokenClient(tokenPath), AuthorizationFilter.class)
                .build();
    }

    @Bean
    @Order(3)
    SecurityFilterChain entraLogin(HttpSecurity http, AuditLog audit, HttpSessionRequestCache requestCache,
            EntraLoginHandlers handlers,
            @Value("${auth.entra-callback-path}") String callback) throws Exception {
        return http.authorizeHttpRequests(requests -> requests
                        .requestMatchers(ENTRA_LOGIN, callback).permitAll()
                        .anyRequest().denyAll())
                .securityContext(context -> context.securityContextRepository(new NullSecurityContextRepository()))
                .requestCache(cache -> cache.requestCache(requestCache))
                .with(AadWebApplicationHttpSecurityConfigurer.aadWebApplication(), Customizer.withDefaults())
                .oauth2Login(login -> login.loginProcessingUrl(callback)
                        .authorizationEndpoint(endpoint -> endpoint
                                .authorizationRequestRepository(BrowserAudit.upstreamRequests(audit)))
                        .successHandler(handlers::success)
                        .failureHandler(handlers::failure))
                .build();
    }
}
