package vn.iotstar;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.TokenType;
import vn.iotstar.entity.User;
import vn.iotstar.repository.TokenRepository;
import vn.iotstar.repository.UserRepository;
import vn.iotstar.services.JwtService;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class JwtAuthIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private TokenRepository tokenRepository;

    @Autowired
    private JwtService jwtService;

    @BeforeEach
    void setUp() {
        tokenRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    void signupLoginAndAccessProtectedEndpointsWithNimbusJwt() throws Exception {
        signup("trungnh@hcmute.edu.vn", "123456", "Nguyen Huu Trung");

        JsonNode loginBody = login("trungnh@hcmute.edu.vn", "123456");
        String accessToken = loginBody.get("token").asText();
        String refreshToken = loginBody.get("refreshToken").asText();

        assertThat(accessToken).isNotBlank();
        assertThat(refreshToken).isNotBlank();

        // Verify token structure with Nimbus SignedJWT
        SignedJWT parsedAccess = SignedJWT.parse(accessToken);
        assertThat(parsedAccess.getHeader().getAlgorithm().getName()).isEqualTo("HS256");
        assertThat(parsedAccess.getJWTClaimsSet().getSubject()).isEqualTo("trungnh@hcmute.edu.vn");
        assertThat(parsedAccess.getJWTClaimsSet().getStringClaim(JwtService.CLAIM_TOKEN_TYPE)).isEqualTo("ACCESS");

        // Both ACCESS and REFRESH tokens must be persisted in database
        List<Token> storedTokens = tokenRepository.findAll();
        assertThat(storedTokens).hasSize(2);
        assertThat(storedTokens).extracting(Token::getTokenType)
                .containsExactlyInAnyOrder(TokenType.ACCESS, TokenType.REFRESH);

        // Protected endpoints succeed with valid access token
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("trungnh@hcmute.edu.vn"))
                .andExpect(jsonPath("$.password").doesNotExist());

        mockMvc.perform(get("/users/").header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].email").value("trungnh@hcmute.edu.vn"));

        mockMvc.perform(get("/auth/tokens").header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2));

        // Thymeleaf views render cleanly
        mockMvc.perform(get("/login")).andExpect(status().isOk());
        mockMvc.perform(get("/user/profile")).andExpect(status().isOk());

        // Refresh token must NOT be accepted as a Bearer access token
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + refreshToken))
                .andExpect(status().isUnauthorized());

        // Missing token returns 401
        mockMvc.perform(get("/users/me"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void refreshTokenRotatesOldRefreshTokenAndPreventsReuse() throws Exception {
        signup("student@hcmute.edu.vn", "secret123", "Student Test");
        JsonNode loginBody = login("student@hcmute.edu.vn", "secret123");
        String oldRefreshToken = loginBody.get("refreshToken").asText();

        MvcResult refreshResult = mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", oldRefreshToken))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        JsonNode refreshed = objectMapper.readTree(refreshResult.getResponse().getContentAsString());
        String newAccessToken = refreshed.get("token").asText();
        String newRefreshToken = refreshed.get("refreshToken").asText();

        assertThat(newRefreshToken).isNotEqualTo(oldRefreshToken);

        // New access token works
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + newAccessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("student@hcmute.edu.vn"));

        // Reusing rotated old refresh token is rejected with 401
        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", oldRefreshToken))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void revokeAndLogoutImmediatelyBlockTokenAccess() throws Exception {
        signup("revoke@hcmute.edu.vn", "secret123", "Revoke Test");
        JsonNode loginBody = login("revoke@hcmute.edu.vn", "secret123");
        String accessToken = loginBody.get("token").asText();
        String refreshToken = loginBody.get("refreshToken").asText();

        // Logout revokes both access and refresh tokens in DB
        mockMvc.perform(post("/auth/logout")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", refreshToken))))
                .andExpect(status().isOk());

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", refreshToken))))
                .andExpect(status().isUnauthorized());

        // Login again and test standalone /auth/revoke + /auth/revoke-all
        JsonNode secondLogin = login("revoke@hcmute.edu.vn", "secret123");
        String secondAccess = secondLogin.get("token").asText();
        String secondRefresh = secondLogin.get("refreshToken").asText();

        mockMvc.perform(post("/auth/revoke")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("token", secondRefresh))))
                .andExpect(status().isOk());

        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", secondRefresh))))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/auth/revoke-all")
                        .header("Authorization", "Bearer " + secondAccess))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.revokedCount").value(1));

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + secondAccess))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void invalidAndExpiredTokensReturn401() throws Exception {
        signup("expired@hcmute.edu.vn", "secret123", "Expired Test");
        User user = userRepository.findByEmail("expired@hcmute.edu.vn").orElseThrow();

        // Malformed token
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer not.a.valid.jwt"))
                .andExpect(status().isUnauthorized());

        // Expired Nimbus token
        String expiredToken = jwtService.buildToken(Map.of(), user, TokenType.ACCESS, -5000L);
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + expiredToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.description").value("The JWT token has expired"));
    }

    private void signup(String email, String password, String fullName) throws Exception {
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", email,
                                "password", password,
                                "fullName", fullName
                        ))))
                .andExpect(status().isOk());
    }

    private JsonNode login(String email, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", email,
                                "password", password
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString());
    }
}
