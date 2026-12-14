package vn.iotstar.controllers;

import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.InvalidTokenException;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RefreshTokenRequest;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.models.RevokeTokenRequest;
import vn.iotstar.models.TokenInfoResponse;
import vn.iotstar.services.AuthenticationService;
import vn.iotstar.services.TokenService;

import java.util.List;
import java.util.Map;

@RequestMapping("/auth")
@RestController
public class AuthenticationController {

    private final AuthenticationService authenticationService;
    private final TokenService tokenService;

    public AuthenticationController(
            AuthenticationService authenticationService,
            TokenService tokenService
    ) {
        this.authenticationService = authenticationService;
        this.tokenService = tokenService;
    }

    @PostMapping("/signup")
    public ResponseEntity<User> register(@Valid @RequestBody RegisterUserModel registerUser) {
        User registeredUser = authenticationService.signup(registerUser);
        return ResponseEntity.ok(registeredUser);
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> authenticate(@Valid @RequestBody LoginUserModel loginUser) {
        LoginResponse loginResponse = authenticationService.login(loginUser);
        return ResponseEntity.ok(loginResponse);
    }

    @PostMapping("/refresh")
    public ResponseEntity<LoginResponse> refresh(@Valid @RequestBody RefreshTokenRequest request) {
        LoginResponse loginResponse = authenticationService.refreshToken(request.getRefreshToken());
        return ResponseEntity.ok(loginResponse);
    }

    @PostMapping("/revoke")
    public ResponseEntity<Map<String, String>> revoke(
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @RequestBody(required = false) RevokeTokenRequest request
    ) {
        String tokenToRevoke = null;
        if (request != null && request.getToken() != null && !request.getToken().isBlank()) {
            tokenToRevoke = request.getToken();
        } else if (request != null && request.getRefreshToken() != null && !request.getRefreshToken().isBlank()) {
            tokenToRevoke = request.getRefreshToken();
        } else if (authHeader != null && authHeader.startsWith("Bearer ")) {
            tokenToRevoke = authHeader.substring(7);
        }

        if (tokenToRevoke == null || tokenToRevoke.isBlank()) {
            throw new InvalidTokenException("Provide a token in the request body or Authorization header");
        }

        authenticationService.revokeToken(tokenToRevoke);
        return ResponseEntity.ok(Map.of("message", "Token revoked successfully"));
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout(
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @RequestBody(required = false) RevokeTokenRequest request
    ) {
        User currentUser = getCurrentUser();
        String accessToken = (authHeader != null && authHeader.startsWith("Bearer "))
                ? authHeader.substring(7)
                : null;
        String refreshToken = request != null ? request.getRefreshToken() : null;

        authenticationService.logout(currentUser, accessToken, refreshToken);
        return ResponseEntity.ok(Map.of("message", "Logged out and token(s) revoked"));
    }

    @PostMapping("/revoke-all")
    public ResponseEntity<Map<String, Object>> revokeAll() {
        User currentUser = getCurrentUser();
        int revokedCount = authenticationService.revokeAllTokens(currentUser);
        return ResponseEntity.ok(Map.of(
                "message", "All active tokens revoked",
                "revokedCount", revokedCount
        ));
    }

    @GetMapping("/tokens")
    public ResponseEntity<List<TokenInfoResponse>> listTokens() {
        User currentUser = getCurrentUser();
        return ResponseEntity.ok(tokenService.getUserTokens(currentUser));
    }

    private User getCurrentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return (User) authentication.getPrincipal();
    }
}
