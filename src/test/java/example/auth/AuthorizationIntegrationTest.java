package example.auth;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcOperations;
import jakarta.servlet.Filter;
import jakarta.servlet.http.Cookie;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.session.jdbc.JdbcIndexedSessionRepository;
import org.springframework.session.Session;
import org.springframework.session.SessionRepository;
import org.springframework.session.web.http.SessionRepositoryFilter;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@EnabledIfEnvironmentVariable(named = "AUTH_TEST_DB_URL", matches = ".+")
class AuthorizationIntegrationTest {
    private static final String ISSUER = "http://localhost";
    private static final String REDIRECT = "http://localhost:8081/login/oauth2/code/central";
    private static final String SECRET = "integration-test-client-secret";
    private static final String VERIFIER = "integration-test-verifier-with-at-least-forty-three-characters";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static RSAKey signingKey;

    @Autowired
    WebApplicationContext context;
    @Autowired
    FilterChainProxy security;
    @Autowired
    JdbcOperations jdbc;
    @Autowired
    @Qualifier("springSessionRepositoryFilter")
    Filter sharedSessions;
    @Autowired
    JdbcIndexedSessionRepository sessions;
    @Autowired
    PlatformTransactionManager transactions;
    MockMvc mvc;
    MockMvc secondInstance;

    @DynamicPropertySource
    static void settings(DynamicPropertyRegistry registry) throws Exception {
        signingKey = new RSAKeyGenerator(2048).keyID("integration-key").generate();
        var jwkFile = Files.createTempFile("auth-test-", ".jwk");
        jwkFile.toFile().deleteOnExit();
        Files.writeString(jwkFile, signingKey.toJSONString());
        registry.add("auth.signing-jwk", () -> jwkFile.toUri().toString());
        registry.add("auth.issuer", () -> ISSUER);
        registry.add("AUTH_ISSUER", () -> ISSUER);
        registry.add("spring.datasource.url", () -> System.getenv("AUTH_TEST_DB_URL"));
        registry.add("spring.datasource.username", () -> System.getenv().getOrDefault("AUTH_TEST_DB_USER", "postgres"));
        registry.add("spring.datasource.password", () -> System.getenv().getOrDefault("AUTH_TEST_DB_PASSWORD", ""));
        registry.add("spring.cloud.azure.active-directory.profile.tenant-id", () -> "11111111-1111-1111-1111-111111111111");
        registry.add("spring.cloud.azure.active-directory.credential.client-id", () -> "22222222-2222-2222-2222-222222222222");
        registry.add("spring.cloud.azure.active-directory.credential.client-secret", () -> "unused-entra-test-secret");
        String adminHash = "{bcrypt}" + new BCryptPasswordEncoder(4).encode(SECRET);
        registry.add("auth.registration-admin-secret-hash", () -> adminHash);
    }

    private void client(String id, String kind, String audience, String redirectUri) throws Exception {
        if (jdbc.queryForObject("SELECT count(*) FROM oauth2_registered_client WHERE client_id = ?", Long.class, id) == 0) {
            mvc.perform(register(id, kind, audience, redirectUri)
                            .header("Authorization", basic("registration-admin", SECRET)))
                    .andExpect(status().isCreated());
        } else {
            jdbc.update("""
                    INSERT INTO oauth2_client_audience (registered_client_id, audience)
                    SELECT id, ? FROM oauth2_registered_client WHERE client_id = ?
                    ON CONFLICT (registered_client_id) DO NOTHING
                    """, audience, id);
        }
    }

    private MockHttpServletRequestBuilder register(String id, String kind, String audience, String redirectUri) {
        var payload = JSON.createObjectNode().put("clientId", id).put("clientSecret", secret(id))
                .put("kind", kind).put("audience", audience);
        if (redirectUri != null) {
            payload.put("redirectUri", redirectUri);
        }
        return post("/admin/oauth2/clients").contentType("application/json").content(payload.toString());
    }

    @BeforeEach
    void mvc() throws Exception {
        mvc = MockMvcBuilders.webAppContextSetup(context).addFilters(sharedSessions, security).build();
        var otherRepository = new JdbcIndexedSessionRepository(jdbc, new TransactionTemplate(transactions));
        secondInstance = MockMvcBuilders.webAppContextSetup(context)
                .addFilters(new SessionRepositoryFilter<>(otherRepository), security).build();
        client("partner", "PARTNER", "orders-api", null);
        client("orders", "INTROSPECTOR", "orders-api", null);
        client("billing", "INTROSPECTOR", "billing-api", null);
        client("web", "WEB", "orders-api", REDIRECT);
    }

    @Test
    void onlyAnAdministratorCanRegisterAPartnerThatCanImmediatelyRequestAToken() throws Exception {
        String id = "partner-" + java.util.UUID.randomUUID().toString().substring(0, 12);
        mvc.perform(register(id, "PARTNER", "orders-api", null)).andExpect(status().isUnauthorized());
        var response = mvc.perform(register(id, "PARTNER", "orders-api", null)
                        .header("Authorization", basic("registration-admin", SECRET)))
                .andExpect(status().isCreated()).andReturn();
        assertThat(body(response).has("clientSecret")).isFalse();
        mvc.perform(register(id, "PARTNER", "orders-api", null)
                        .header("Authorization", basic("registration-admin", SECRET)))
                .andExpect(status().isConflict());
        mvc.perform(token(id, secret(id)).param("scope", "write")).andExpect(status().isOk());
    }

    @Test
    void partnerTokenIsRs256AndIntrospectionIsRestrictedToItsApi() throws Exception {
        JsonNode result = body(mvc.perform(token("partner", secret("partner")).param("scope", "read"))
                .andExpect(status().isOk()).andReturn());
        String token = result.get("access_token").asString();
        var jwt = SignedJWT.parse(token);
        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(jwt.verify(new RSASSAVerifier(signingKey.toRSAPublicKey()))).isTrue();
        assertThat(jwt.getJWTClaimsSet().getAudience()).containsExactly("orders-api");
        assertThat(jwt.getJWTClaimsSet().getStringClaim("token_use")).isEqualTo("access");
        assertThat(result.has("id_token")).isFalse();
        assertThat(jwt.getJWTClaimsSet().getClaims()).doesNotContainKey("roles");
        JsonNode claims = body(mvc.perform(introspect("orders", token)).andExpect(status().isOk()).andReturn());
        assertThat(claims.get("active").asBoolean()).isTrue();
        assertThat(claims.get("aud").toString()).isEqualTo("[\"orders-api\"]");
        assertThat(claims.get("client_id").asString()).isEqualTo("partner");
        assertThat(body(mvc.perform(introspect("billing", token)).andExpect(status().isOk()).andReturn()).toString())
                .isEqualTo("{\"active\":false}");
        mvc.perform(introspect("partner", token)).andExpect(status().isForbidden());
        mvc.perform(token("partner", secret("partner")).param("scope", "orders.write")).andExpect(status().isBadRequest());
        mvc.perform(token("partner", "wrong-secret")).andExpect(status().isUnauthorized());
        mvc.perform(post("/oauth2/token").param("grant_type", "client_credentials"))
                .andExpect(status().isUnauthorized());
        assertThat(body(mvc.perform(introspect("orders", "invalid")).andExpect(status().isOk()).andReturn())
                .get("active").asBoolean()).isFalse();
        jdbc.update("""
                UPDATE oauth2_authorization
                SET access_token_issued_at = clock_timestamp() - interval '5 minutes',
                    access_token_expires_at = clock_timestamp() - interval '1 second'
                WHERE access_token_value = ?
                """, token);
        assertThat(body(mvc.perform(introspect("orders", token)).andExpect(status().isOk()).andReturn()).toString())
                .isEqualTo("{\"active\":false}");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM auth_audit_event
                WHERE event_type = 'token' AND client_id = 'partner' AND outcome = 'success'
                """, Long.class)).isPositive();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM auth_audit_event
                WHERE event_type = 'token' AND client_id IS NULL AND error_code = 'invalid_client'
                """, Long.class)).isPositive();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM auth_audit_event
                WHERE event_type = 'token' AND client_id = 'partner' AND error_code = 'invalid_scope'
                """, Long.class)).isPositive();
    }

    @Test
    void browserRedirectAndEntraDenialShareAnAuditCorrelationId() throws Exception {
        var start = mvc.perform(authorize()).andExpect(status().is3xxRedirection()).andReturn();
        assertThat(start.getResponse().getRedirectedUrl()).endsWith("/oauth2/authorization/azure");
        Cookie cookie = start.getResponse().getCookie("SESSION");
        assertThat(cookie).isNotNull();
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getSecure()).isTrue();
        var upstream = mvc.perform(get("/oauth2/authorization/azure")
                        .cookie(cookie)).andExpect(status().is3xxRedirection()).andReturn();
        String location = upstream.getResponse().getRedirectedUrl();
        assertThat(URI.create(location).getHost()).isEqualTo("login.microsoftonline.com");
        assertThat(query(location, "redirect_uri")).isEqualTo(ISSUER + SecurityConfiguration.ENTRA_CALLBACK);
        secondInstance.perform(get(SecurityConfiguration.ENTRA_CALLBACK).cookie(cookie)
                        .param("state", query(location, "state")).param("error", "access_denied"))
                .andExpect(status().is3xxRedirection())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl(
                        ISSUER + "/login-failure"));
        mvc.perform(get("/login-failure")).andExpect(status().isUnauthorized());
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM auth_audit_event started
                JOIN auth_audit_event failed USING (correlation_id)
                WHERE started.event_type = 'entra_login' AND started.outcome = 'started'
                  AND failed.outcome = 'failure' AND failed.error_code = 'access_denied'
                  AND started.client_id = 'web' AND failed.client_id = 'web'
                """, Long.class)).isPositive();
    }

    @Test
    void browserCodeExchangeIssuesAnRs256IdTokenWithMinimalClaims() throws Exception {
        String savedQuery = authorize().buildRequest(context.getServletContext()).getQueryString();
        Cookie cookie = authenticatedSession(sessions, savedQuery);
        secondInstance.perform(get("/login-success").cookie(cookie)).andExpect(status().is3xxRedirection())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl(
                        ISSUER + "/oauth2/authorize?" + savedQuery));
        mvc.perform(get("/login-success").cookie(cookie)).andExpect(status().isUnauthorized());
        var authorization = secondInstance.perform(authorize().cookie(cookie)).andExpect(status().is3xxRedirection()).andReturn();
        String code = query(authorization.getResponse().getRedirectedUrl(), "code");
        var form = post("/oauth2/token").header("Authorization", basic("web", secret("web")))
                .param("grant_type", "authorization_code").param("code", code)
                .param("redirect_uri", REDIRECT).param("code_verifier", VERIFIER);
        JsonNode tokens = body(mvc.perform(form).andExpect(status().isOk()).andReturn());
        SignedJWT jwt = SignedJWT.parse(tokens.get("id_token").asString());
        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(jwt.verify(new RSASSAVerifier(signingKey.toRSAPublicKey()))).isTrue();
        assertThat(jwt.getJWTClaimsSet().getSubject()).isEqualTo("local-entra-subject");
        assertThat(jwt.getJWTClaimsSet().getAudience()).containsExactly("web");
        assertThat(jwt.getJWTClaimsSet().getClaims()).doesNotContainKeys("email", "name", "groups", "roles");
        JsonNode published = body(mvc.perform(get("/oauth2/jwks")).andExpect(status().isOk()).andReturn())
                .get("keys").get(0);
        assertThat(published.get("kid").asString()).isEqualTo(jwt.getHeader().getKeyID());
        assertThat(published.has("d")).isFalse();
        String accessToken = tokens.get("access_token").asString();
        var accessJwt = SignedJWT.parse(accessToken);
        assertThat(accessJwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(accessJwt.verify(new RSASSAVerifier(signingKey.toRSAPublicKey()))).isTrue();
        assertThat(accessJwt.getJWTClaimsSet().getStringClaim("token_use")).isEqualTo("access");
        assertThat(accessJwt.getJWTClaimsSet().getStringListClaim("roles"))
                .containsExactly("ROLE_ORDERS_READER", "ROLE_REPORTS_READER");
        assertThat(accessJwt.getJWTClaimsSet().getAudience()).containsExactly("orders-api");
        assertThat(body(mvc.perform(introspect("orders", accessToken)).andExpect(status().isOk()).andReturn())
                .get("active").asBoolean()).isTrue();
        assertThat(body(mvc.perform(introspect("orders", tokens.get("id_token").asString()))
                .andExpect(status().isOk()).andReturn()).get("active").asBoolean()).isFalse();
        JsonNode userInfo = body(mvc.perform(get("/userinfo")
                        .header("Authorization", "Bearer " + accessToken)).andExpect(status().isOk()).andReturn());
        assertThat(userInfo.get("sub").asString()).isEqualTo("local-entra-subject");
        mvc.perform(form).andExpect(status().isBadRequest());
    }

    private MockHttpServletRequestBuilder authorize() throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes(StandardCharsets.US_ASCII));
        return get("/oauth2/authorize")
                .queryParam("response_type", "code").queryParam("client_id", "web")
                .queryParam("redirect_uri", REDIRECT).queryParam("scope", "openid read")
                .queryParam("state", "browser-test-state").queryParam("nonce", "browser-test-nonce")
                .queryParam("code_challenge", Base64.getUrlEncoder().withoutPadding().encodeToString(digest))
                .queryParam("code_challenge_method", "S256");
    }

    private static <S extends Session> Cookie authenticatedSession(SessionRepository<S> repository, String query) {
        S session = repository.createSession();
        session.setAttribute(EntraLoginHandlers.RESUME, query);
        var principal = EntraLoginHandlers.authenticatedIdentity("local-entra-subject", Instant.now(),
                java.util.List.of("ROLE_REPORTS_READER", "ROLE_ORDERS_READER"));
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                new SecurityContextImpl(principal));
        repository.save(session);
        return new Cookie("SESSION", Base64.getEncoder().encodeToString(
                session.getId().getBytes(StandardCharsets.UTF_8)));
    }

    private static MockHttpServletRequestBuilder token(String client, String secret) {
        return post("/oauth2/token").header("Authorization", basic(client, secret))
                .param("grant_type", "client_credentials");
    }

    private static MockHttpServletRequestBuilder introspect(String client, String token) {
        return post("/oauth2/introspect")
                .header("Authorization", basic(client, secret(client))).param("token", token);
    }

    private static String basic(String client, String secret) {
        return "Basic " + Base64.getEncoder().encodeToString((client + ":" + secret).getBytes(StandardCharsets.UTF_8));
    }

    private static String secret(String client) {
        return SECRET + "-" + client;
    }

    private static String query(String url, String name) {
        String value = UriComponentsBuilder.fromUriString(url).build().getQueryParams().getFirst(name);
        assertThat(value).as("query parameter %s of %s", name, url).isNotNull();
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }

    private static JsonNode body(MvcResult result) throws Exception {
        return JSON.readTree(result.getResponse().getContentAsString());
    }
}
