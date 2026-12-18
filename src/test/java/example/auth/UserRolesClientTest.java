package example.auth;

import java.net.URI;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;

class UserRolesClientTest {
    private static final URI ENDPOINT = URI.create("https://localhost:8080/demo/api/v1/user");
    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    private final UserRolesClient client = new UserRolesClient(builder.build(), ENDPOINT);
    private final UUID userId = UUID.randomUUID();

    @Test
    void readsDistinctRolesFromUserInfo() {
        server.expect(requestTo(ENDPOINT + "/" + userId)).andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("""
                        {"name":"Example","roles":["ROLE_REPORTS","ROLE_ORDERS","ROLE_REPORTS"]}
                        """, MediaType.APPLICATION_JSON));
        assertThat(client.roles(userId)).containsExactly("ROLE_ORDERS", "ROLE_REPORTS");
        server.verify();
    }

    @Test
    void rejectsMissingRolesAndFailedResponses() {
        server.expect(requestTo(ENDPOINT + "/" + userId)).andRespond(withSuccess("{}", MediaType.APPLICATION_JSON));
        server.expect(requestTo(ENDPOINT + "/" + userId)).andRespond(withServerError());
        assertThatThrownBy(() -> client.roles(userId)).isInstanceOf(UserRolesClient.LookupFailed.class);
        assertThatThrownBy(() -> client.roles(userId)).isInstanceOf(UserRolesClient.LookupFailed.class);
        server.verify();
    }
}
