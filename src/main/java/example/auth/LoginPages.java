package example.auth;

import java.io.IOException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
record LoginPages(AuthProperties properties) {
    @GetMapping("/login-success")
    void success(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var session = request.getSession(false);
        if (session != null && session.getAttribute(EntraLoginHandlers.RESUME) instanceof String query) {
            session.removeAttribute(EntraLoginHandlers.RESUME);
            response.sendRedirect(properties.issuer() + "/oauth2/authorize?" + query);
            return;
        }
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
    }

    @GetMapping("/login-failure")
    @ResponseStatus(HttpStatus.UNAUTHORIZED)
    String failure() {
        return "Microsoft Entra sign-in could not be completed";
    }
}
