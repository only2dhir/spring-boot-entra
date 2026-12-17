# Central authentication service

Spring Boot 4.1.1 on Java 21. Microsoft Entra is the upstream OpenID Connect provider. This service publishes its own issuer, discovery document, and JWKS and uses PostgreSQL for registered clients, authorizations, and audit events.

| Client | Grant | Result |
| --- | --- | --- |
| Internal web application | Authorization Code with S256 PKCE and client authentication | RS256-signed ID token and RS256-signed JWT access token. The ID token identifies the user by a pseudonymous, issuer-scoped subject. |
| Partner microservice | Client Credentials | Five-minute RS256-signed JWT access token for its configured API audience and permitted scopes. |
| Internal API | Local JWT validation using the issuer JWKS | Validates the signature, issuer, expiry, audience, access-token purpose, and required scopes. |

## Configure and run

1. Provision a PostgreSQL database and role. Set `AUTH_DB_URL`, `AUTH_DB_USER`, and `AUTH_DB_PASSWORD`. Flyway creates the schema. The default URL is `jdbc:postgresql://localhost:5432/auth`.
2. Create a single-tenant Entra **Web** app registration. Add `https://auth.example.com/login/oauth2/code/` as the redirect URI, including the trailing slash. Set `AUTH_ISSUER=https://auth.example.com`, `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, and `ENTRA_CLIENT_SECRET`. Use Entra enterprise application assignment and Conditional Access to control who can sign in.
3. Mount a durable private RSA JWK containing a `kid`, and set `AUTH_SIGNING_JWK=file:/path/to/signing.jwk`. The service publishes the public key. Use a private directory with restricted permissions. Keep the issuer and the private key consistent across restarts and replicas.
4. Copy [the example client configuration](config/clients.example.yml) into your deployment configuration. Register a distinct client ID and random secret for each application and API. Supply the `{bcrypt}` hashes in the auth service configuration and give each application its own raw secret through its secret store. Set `SPRING_CONFIG_ADDITIONAL_LOCATION=file:/path/to/clients.yml` to load the file. Use the same configuration on all replicas. Restart after registration changes.
5. Run `mvn spring-boot:run`, or package with `mvn package` and run the resulting JAR. Serve the configured issuer over HTTPS. A reverse proxy or ingress must accept the configured issuer hostname and route its OAuth endpoints to this application. Every replica must use the same PostgreSQL database, issuer, client configuration, and signing key. Spring Session JDBC stores browser sessions, including the pending Entra authorization request and the signed-in security context. Requests can move between replicas throughout sign-in. The session cookie carries the session ID and the session expires after 30 minutes of inactivity.

The provisioning helper creates the RSA JWK and hashes client secrets. In PowerShell, from the repository root:

```powershell
mvn -q dependency:build-classpath "-Dmdep.outputFile=target/provision-classpath.txt"
$authClasspath = (Get-Content target/provision-classpath.txt -Raw).Trim()
java --class-path $authClasspath tools/Provision.java jwk C:/private-auth/signing.jwk
java --class-path $authClasspath tools/Provision.java hash
```

The parent directory for the JWK must exist. The hash command prompts without echo. For local loopback HTTP testing, override `SERVER_SERVLET_SESSION_COOKIE_SECURE=false` and register the matching loopback callback in Entra. Keep the secure cookie enabled over HTTPS.

## Connect an internal web application

Use Spring Boot's OAuth2 client starter and set the issuer URI to `AUTH_ISSUER`. Use that web application's client ID, raw client secret, `client_secret_basic`, scope `openid`, and the exact redirect URI registered with the auth service. Configure Spring Security's `DefaultOAuth2AuthorizationRequestResolver` with `OAuth2AuthorizationRequestCustomizers.withPkce()` so confidential web clients also send an S256 code challenge. Protect browser routes with `oauth2Login` and start the flow at the web app's `/oauth2/authorization/central` if its registration ID is `central`.

The auth service resumes the original authorization request following Entra sign-in. The client verifies the returned ID token using issuer discovery and creates its local login session. Web clients that also need delegated access to a particular API can register its audience and scopes and request those scopes alongside `openid`. Use the access token for API calls.

## Connect a partner client and its API

The partner sends a form-encoded `grant_type=client_credentials` request with an explicit scope to `POST /oauth2/token`. For example, use this in a shell that supports POSIX line continuations. Curl prompts for the registered client's secret.

Each registration is limited to one audience. An integration that calls independently protected APIs uses a registration for each audience.

```sh
curl --user logistics-partner \
  --data grant_type=client_credentials \
  --data scope=orders.read \
  https://auth.example.com/oauth2/token
```

The partner sends the returned access token in the API request's `Authorization: Bearer …` header. Web applications use the same access-token format after completing Entra sign-in. Configure a web registration with the API's audience and scopes, and request those scopes alongside `openid`.

The public JWKS is at **`GET /oauth2/jwks`**. Its URL is also published in OIDC discovery at `GET /.well-known/openid-configuration`. A Spring Boot resource server can use the following decoder bean with `spring-boot-starter-security-oauth2-resource-server`:

```java
@Bean
JwtDecoder jwtDecoder() {
    String issuer = "https://auth.example.com";
    var decoder = NimbusJwtDecoder.withJwkSetUri(issuer + "/oauth2/jwks")
            .jwsAlgorithm(SignatureAlgorithm.RS256)
            .build();
    decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
            JwtValidators.createDefaultWithIssuer(issuer),
            new JwtClaimValidator<List<String>>("aud", aud -> aud != null && aud.contains("orders-api")),
            new JwtClaimValidator<String>("token_use", "access"::equals)));
    return decoder;
}
```

Configure `http.oauth2ResourceServer(server -> server.jwt(Customizer.withDefaults()))` and require the scope for each API route, for example `hasAuthority("SCOPE_orders.read")`. Signed JWT payloads are readable. They contain authorization claims and identifiers, so keep personal data and secrets out of them.

### Verified claims endpoint

An API with its own `introspector` registration can send the JWT as the form field `token` to **`POST /oauth2/introspect`**, using its client ID and secret for HTTP Basic authentication. The endpoint verifies the JWT and checks the stored authorization. It returns claims for an active access token issued for the API's audience. Invalid, expired, revoked, and cross-audience tokens return `{"active":false}`.

Local JWT verification works independently of the auth service after the API has loaded the public key. A locally verified JWT can remain usable until expiry after server-side revocation or a permission change. Use authenticated introspection when the API needs the current authorization state. Request fresh tokens when upgrading from the earlier opaque-token release.

## Audit and verification

`auth_audit_event` records authorization requests, Entra login starts and callback outcomes, and token endpoint outcomes. Browser redirects and matching callbacks carry the same correlation ID. Browser audit attribution identifies the destination registration when both its client ID and exact redirect URI match. Token audit attribution uses the authenticated client. Invalid client credentials leave the client column empty. SQL audit fields contain bounded identifiers and error codes. Set database access controls and retention for both the audit data and authorization rows, which contain bearer credentials.

```sql
SELECT occurred_at, correlation_id, event_type, outcome, client_id, provider,
       subject, grant_type, scopes, error_code
FROM auth_audit_event
ORDER BY id DESC
LIMIT 50;
```

To run the integration suite, point `AUTH_TEST_DB_URL` at a disposable PostgreSQL database. Optionally provide `AUTH_TEST_DB_USER` and `AUTH_TEST_DB_PASSWORD`, then run `mvn test`. The suite uses the real Entra starter for the upstream redirect and checks its failure callback. It loads browser state through a second JDBC session repository and uses an authenticated session fixture for the downstream code exchange. It verifies RS256 access tokens and JWKS without tenant credentials.
