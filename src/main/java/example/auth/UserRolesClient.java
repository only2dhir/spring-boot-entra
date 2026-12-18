package example.auth;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

@Component
class UserRolesClient {
    private final RestClient client;
    private final URI endpoint;

    @Autowired
    UserRolesClient(RestClient.Builder builder, @Value("${auth.user-info-base-url}") URI endpoint) {
        this(withTimeouts(builder), endpoint);
    }

    UserRolesClient(RestClient client, URI endpoint) {
        if (!"https".equals(endpoint.getScheme()) || endpoint.getHost() == null
                || endpoint.getUserInfo() != null || endpoint.getQuery() != null || endpoint.getFragment() != null) {
            throw new IllegalArgumentException("Configure an HTTPS user-info base URL");
        }
        this.endpoint = URI.create(endpoint.toString().replaceFirst("/+$", ""));
        this.client = client;
    }

    private static RestClient withTimeouts(RestClient.Builder builder) {
        var http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
        var requests = new JdkClientHttpRequestFactory(http);
        requests.setReadTimeout(Duration.ofSeconds(3));
        return builder.requestFactory(requests).build();
    }

    List<String> roles(UUID userId) {
        try {
            return client.get().uri(URI.create(endpoint + "/" + userId))
                    .accept(MediaType.APPLICATION_JSON)
                    .exchange((request, response) -> {
                        if (!response.getStatusCode().is2xxSuccessful()) {
                            throw new LookupFailed();
                        }
                        var info = response.bodyTo(UserInfo.class);
                        if (info == null || info.roles() == null || info.roles().size() > 64
                                || info.roles().stream().anyMatch(role -> role == null
                                || !role.matches("[A-Za-z0-9_.:-]{1,64}"))) {
                            throw new LookupFailed();
                        }
                        return info.roles().stream().distinct().sorted().toList();
                    });
        } catch (RestClientException error) {
            throw new LookupFailed();
        }
    }

    record UserInfo(List<String> roles) {}

    static final class LookupFailed extends RuntimeException {}
}
