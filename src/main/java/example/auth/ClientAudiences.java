package example.auth;

import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.stereotype.Component;

@Component
record ClientAudiences(JdbcOperations jdbc) {
    String find(String registrationId) {
        return jdbc.query("SELECT audience FROM oauth2_client_audience WHERE registered_client_id = ?",
                rows -> rows.next() ? rows.getString(1) : null, registrationId);
    }
}
