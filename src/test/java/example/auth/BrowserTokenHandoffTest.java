package example.auth;

import java.net.URI;
import java.time.Instant;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;

import static org.assertj.core.api.Assertions.assertThat;

class BrowserTokenHandoffTest {
    private final BrowserTokenHandoff handoff = new BrowserTokenHandoff(
            new AuthProperties(URI.create("https://abc.xyz/demo"), new ByteArrayResource(new byte[0])),
            "web", "test-secret");
    private final TestingAuthenticationToken user = new TestingAuthenticationToken("user", null, "ROLE_READER");
    private final MockHttpServletRequest request = new MockHttpServletRequest();

    @Test
    void returnsOriginalJwtFromSessionWithNoStore() {
        saveToken(Instant.now().plusSeconds(60));

        var response = handoff.accessToken(user, request, "1");

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getHeaders().getCacheControl()).isEqualTo("no-store");
        assertThat(response.getBody()).containsEntry("access_token", "header.payload.signature")
                .containsEntry("token_type", "Bearer");
        assertThat(handoff.accessToken(user, request, null).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void rejectsMissingOrExpiredToken() {
        assertThat(handoff.accessToken(user, request, "1").getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        saveToken(Instant.now().minusSeconds(1));
        assertThat(handoff.accessToken(user, request, "1").getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    private void saveToken(Instant expiration) {
        var registration = ClientRegistration.withRegistrationId("central-browser")
                .clientId("web")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://abc.xyz/demo/browser/callback")
                .authorizationUri("https://abc.xyz/demo/oauth2/authorize")
                .tokenUri("https://abc.xyz/demo/oauth2/token")
                .build();
        var token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "header.payload.signature",
                Instant.now().minusSeconds(120), expiration, Set.of("read"));
        new HttpSessionOAuth2AuthorizedClientRepository().saveAuthorizedClient(
                new OAuth2AuthorizedClient(registration, user.getName(), token),
                user, request, new MockHttpServletResponse());
    }
}
