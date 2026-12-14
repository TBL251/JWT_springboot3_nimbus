package vn.iotstar.services;

import com.nimbusds.jwt.JWTClaimsSet;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.TokenType;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.InvalidTokenException;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.repository.UserRepository;

@Service
public class AuthenticationService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final TokenService tokenService;

    public AuthenticationService(
            UserRepository userRepository,
            AuthenticationManager authenticationManager,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            TokenService tokenService
    ) {
        this.authenticationManager = authenticationManager;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.tokenService = tokenService;
    }

    @Transactional
    public User signup(RegisterUserModel input) {
        if (userRepository.findByEmail(input.getEmail()).isPresent()) {
            throw new IllegalArgumentException("Email is already registered");
        }

        User user = new User();
        user.setFullName(input.getFullName());
        user.setEmail(input.getEmail());
        user.setImages(input.getImages() != null ? input.getImages() : "");
        user.setPassword(passwordEncoder.encode(input.getPassword()));

        return userRepository.save(user);
    }

    public User authenticate(LoginUserModel input) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        input.getEmail(),
                        input.getPassword()
                )
        );

        return userRepository.findByEmail(input.getEmail())
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));
    }

    @Transactional
    public LoginResponse login(LoginUserModel input) {
        User authenticatedUser = authenticate(input);
        return issueTokenPair(authenticatedUser);
    }

    @Transactional
    public LoginResponse refreshToken(String rawRefreshToken) {
        JWTClaimsSet claims = jwtService.parseAndVerify(rawRefreshToken);
        if (jwtService.extractTokenType(claims) != TokenType.REFRESH) {
            throw new InvalidTokenException("Provided token is not a refresh token");
        }

        Token storedRefresh = tokenService.requireActiveToken(claims.getJWTID(), TokenType.REFRESH);
        User user = userRepository.findByEmail(claims.getSubject())
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        // Rotate refresh token: revoke the consumed token before issuing a fresh pair.
        tokenService.revokeTokenEntity(storedRefresh);
        return issueTokenPair(user);
    }

    @Transactional
    public void revokeToken(String rawToken) {
        tokenService.revokeByRawToken(rawToken, null);
    }

    @Transactional
    public void logout(User user, String accessToken, String refreshToken) {
        if (accessToken != null && !accessToken.isBlank()) {
            tokenService.revokeByRawToken(accessToken, user.getEmail());
        }
        if (refreshToken != null && !refreshToken.isBlank()) {
            tokenService.revokeByRawToken(refreshToken, user.getEmail());
        }
    }

    @Transactional
    public int revokeAllTokens(User user) {
        return tokenService.revokeAllUserTokens(user);
    }

    private LoginResponse issueTokenPair(User user) {
        String accessToken = jwtService.generateAccessToken(user);
        String refreshToken = jwtService.generateRefreshToken(user);

        tokenService.saveToken(user, accessToken, TokenType.ACCESS);
        tokenService.saveToken(user, refreshToken, TokenType.REFRESH);

        return LoginResponse.builder()
                .token(accessToken)
                .refreshToken(refreshToken)
                .expiresIn(jwtService.getExpirationTime())
                .refreshExpiresIn(jwtService.getRefreshExpirationTime())
                .build();
    }
}
