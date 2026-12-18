# Central authentication service

Spring Boot 4.1.1 on Java 21. Microsoft Entra is the upstream OpenID Connect provider. This service publishes its own issuer, discovery document, and JWKS and uses PostgreSQL for registered clients, authorizations, and audit events.

| Client | Grant | Result |
| --- | --- | --- |
| Internal web application | Authorization Code with S256 PKCE and client authentication | RS256-signed ID token and RS256-signed JWT access token. The ID token identifies the user by a pseudonymous, issuer-scoped subject. |
| Partner microservice | Client Credentials | Five-minute RS256-signed JWT access token for its configured API audience and permitted scopes. |
| Internal API | Local JWT validation using the issuer JWKS | Validates the signature, issuer, expiry, audience, access-token purpose, and API authorization rules. |

## Configure and run

1. Provision a PostgreSQL database and role. Set `AUTH_DB_URL`, `AUTH_DB_USER`, and `AUTH_DB_PASSWORD`. Liquibase creates and upgrades the schema. The default URL is `jdbc:postgresql://localhost:5432/auth`.
2. Create a single-tenant Entra **Web** app registration. Add `https://auth.example.com/login/oauth2/code/entramfa/` as the redirect URI, including the trailing slash. Set `AUTH_ISSUER=https://auth.example.com`, `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, and `ENTRA_CLIENT_SECRET`. Use Entra enterprise application assignment and Conditional Access to control who can sign in.
3. Mount a durable private RSA JWK containing a `kid`, and set `AUTH_SIGNING_JWK=file:/path/to/signing.jwk`. The service publishes the public key. Use a private directory with restricted permissions. Keep the issuer and the private key consistent across restarts and replicas.
4. Configure `AUTH_REGISTRATION_ADMIN_SECRET_HASH` as a `{bcrypt}` hash if you want to enable the registration endpoint. Use a distinct administrator secret and limit ingress to trusted operators. Client registrations and their audiences are stored in PostgreSQL.
5. Run `mvn spring-boot:run`, or package with `mvn package` and run the resulting JAR. Serve the configured issuer over HTTPS. A reverse proxy or ingress must accept the configured issuer hostname and route its OAuth endpoints to this application. Every replica must use the same PostgreSQL database, issuer, client configuration, and signing key. Spring Session JDBC stores browser sessions, including the pending Entra authorization request and the signed-in security context. Requests can move between replicas throughout sign-in. The session cookie carries the session ID and the session expires after 30 minutes of inactivity.

The provisioning helper creates the RSA JWK and hashes client secrets. In PowerShell, from the repository root:

```powershell
mvn -q dependency:build-classpath "-Dmdep.outputFile=target/provision-classpath.txt"
$authClasspath = (Get-Content target/provision-classpath.txt -Raw).Trim()
java --class-path $authClasspath tools/Provision.java jwk C:/private-auth/signing.jwk
java --class-path $authClasspath tools/Provision.java hash
```

The parent directory for the JWK must exist. The hash command prompts without echo. For local loopback HTTP testing, override `SERVER_SERVLET_SESSION_COOKIE_SECURE=false` and register the matching loopback callback in Entra. Keep the secure cookie enabled over HTTPS.

## Register OAuth clients

Send HTTPS `POST /admin/oauth2/clients` with `Content-Type: application/json` and Basic credentials for `registration-admin`. The endpoint stores a BCrypt hash and returns the registration without its secret. A duplicate client ID returns `409`.

```json
{
  "kind": "PARTNER",
  "clientId": "logistics-partner",
  "clientSecret": "<replace-with-a-random-base64url-secret-of-32-to-72-characters>",
  "audience": "orders-api"
}
```

Use `WEB` with an exact `redirectUri` for browser apps, or `INTROSPECTOR` with the API's audience for claims endpoint credentials. Partner registrations use `client_credentials`. Web registrations use `authorization_code` with PKCE. Both can request `read` and `write`. Web apps also request `openid` for OIDC. The OAuth server still checks that requested scopes are registered as part of token issuance.

On upgrade from Flyway, Liquibase adopts the existing authorization and session tables. The previous YAML held the audiences, so copy each existing registration's audience into the new table before it requests another token. For example:

```sql
INSERT INTO oauth2_client_audience (registered_client_id, audience)
SELECT id, 'orders-api' FROM oauth2_registered_client WHERE client_id = 'logistics-partner'
ON CONFLICT (registered_client_id) DO UPDATE SET audience = EXCLUDED.audience;
```

## Connect an internal web application

Use Spring Boot's OAuth2 client starter and set the issuer URI to `AUTH_ISSUER`. Use that web application's client ID, raw client secret, `client_secret_basic`, scope `openid`, and the exact redirect URI registered with the auth service. Configure Spring Security's `DefaultOAuth2AuthorizationRequestResolver` with `OAuth2AuthorizationRequestCustomizers.withPkce()` so confidential web clients also send an S256 code challenge. Protect browser routes with `oauth2Login` and start the flow at the web app's `/oauth2/authorization/central` if its registration ID is `central`.

The Entra callback URL is the public issuer plus `/login/oauth2/code/entramfa/`. To customize the callback suffix, set `AUTH_ENTRA_CALLBACK_PATH` and update the Entra app registration. A successful callback saves the authenticated session and redirects directly to `/oauth2/authorize` with the saved query. The resumed OAuth request sends the authorization code to the web client's registered redirect URI. A failed callback returns HTTP 401. The client verifies the returned ID token using issuer discovery and creates its local login session. Web clients that call an API register its audience and can request `read` or `write` alongside `openid`. Use the access token for API calls.

### React app served by Nginx

Use the deployed auth service's context path as the auth base path in React. This example uses `/central-svc-auth`. The login button navigates to `/central-svc-auth/browser/login/central-browser`. The backend performs the authorization-code exchange and redirects to `https://abc.xyz/login-success`. A failed browser callback or an Entra failure associated with this browser client redirects to `https://abc.xyz/login-failure`.

1. Set `SERVER_SERVLET_CONTEXT_PATH=/central-svc-auth` and `AUTH_ISSUER=https://abc.xyz/central-svc-auth`. Register a dedicated `WEB` OAuth client with redirect URI `https://abc.xyz/central-svc-auth/browser/callback` and the target API audience. Set `AUTH_BROWSER_CLIENT_ID` and `AUTH_BROWSER_CLIENT_SECRET` to that registration's credentials. The backend requests `openid read`.
2. Configure Nginx to preserve the `/central-svc-auth` prefix when proxying to Spring and serve the React app for `/login-success` and `/login-failure`. Register the generated callback URL `https://abc.xyz/central-svc-auth/login/oauth2/code/entramfa/` in Entra. The Spring backend must be able to reach the public issuer's token and JWKS endpoints.
3. On the React success route, fetch the token over the same origin. The backend uses the HttpOnly session cookie to authorize this request and returns the signed access JWT in JSON with `Cache-Control: no-store`. Keep the token in React memory and use it as a bearer credential for API calls. A `401` means the browser must sign in again.

```js
const authBasePath = "/central-svc-auth"; // Read from your UI deployment config.
const response = await fetch(`${authBasePath}/browser/access-token`, {
  credentials: "same-origin",
  headers: { "X-Token-Handoff": "1" },
});
if (response.status === 401) {
  window.location.assign(`${authBasePath}/browser/login/central-browser`);
} else if (!response.ok) {
  window.location.assign("/login-failure");
} else {
  const { access_token } = await response.json();
  // Keep access_token in React state and use it for API requests.
}
```

### User roles

Set `AUTH_USER_INFO_BASE_URL` to the HTTPS user-info base URL without the user ID. It defaults to `https://localhost:8080/demo/api/v1/user`. After Entra authentication, the auth service appends the verified Entra ID token's `oid` (the user's object ID in the configured tenant) and sends a server-side GET. Point deployed replicas at the trusted user-info service. The lookup currently sends no application credentials.

The endpoint should return a JSON object such as `{"roles":["ROLE_ORDERS_READER","ROLE_REPORTS_READER"]}`. The auth service uses those role names as authorities and includes them in the browser user's **access token** as the `roles` array. Extra user-info fields are discarded. An empty array grants zero roles. A missing or malformed role list, connection failure, or unsuccessful response stops sign-in and records an audit failure. Partner Client Credentials access tokens carry application scopes.

Roles are loaded on a fresh Entra sign-in and stored in the shared login session. Existing browser sessions should sign in again after upgrading or after a role change. APIs that use role-based checks must map the validated `roles` claim to Spring Security authorities before enforcing role-based rules. For role values such as `ROLE_ORDERS_READER`, preserve the prefix and use `hasRole("ORDERS_READER")`.

## Connect a partner client and its API

The partner sends a form-encoded `grant_type=client_credentials` request with an explicit scope to `POST /oauth2/token`. For example, use this in a shell that supports POSIX line continuations. Curl prompts for the registered client's secret.

Each registration is limited to one audience. An integration that calls independently protected APIs uses a registration for each audience.

```sh
curl --user logistics-partner \
  --data grant_type=client_credentials \
  --data scope=read \
  https://auth.example.com/oauth2/token
```

The partner sends the returned access token in the API request's `Authorization: Bearer …` header. Web applications use the same access-token format after completing Entra sign-in. Configure a web registration with the API's audience and scopes, and request those `read` and `write` alongside `openid`.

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

Configure `http.oauth2ResourceServer(server -> server.jwt(Customizer.withDefaults()))` and use role-based rules for user-only routes, for example `hasRole("ORDERS_READER")` after mapping the `roles` claim. An endpoint that accepts partner requests can require an authenticated access token for its audience. Signed JWT payloads are readable, so keep secrets and personal data out of the claims.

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
