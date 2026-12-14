package vn.iotstar.services;

import com.nimbusds.jwt.JWTClaimsSet;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.TokenType;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.InvalidTokenException;
import vn.iotstar.models.TokenInfoResponse;
import vn.iotstar.repository.TokenRepository;

import java.util.List;

@Service
public class TokenService {

    private final TokenRepository tokenRepository;
    private final JwtService jwtService;

    public TokenService(TokenRepository tokenRepository, JwtService jwtService) {
        this.tokenRepository = tokenRepository;
        this.jwtService = jwtService;
    }

    @Transactional
    public Token saveToken(User user, String rawToken, TokenType tokenType) {
        JWTClaimsSet claims = jwtService.parseAndVerify(rawToken);
        Token entity = Token.builder()
                .user(user)
                .jti(claims.getJWTID())
                .token(rawToken)
                .tokenType(tokenType)
                .revoked(false)
                .expired(false)
                .expiresAt(claims.getExpirationTime())
                .build();
        return tokenRepository.save(entity);
    }

    public boolean isTokenActive(String jti) {
        return tokenRepository.findByJti(jti)
                .map(Token::isUsable)
                .orElse(false);
    }

    public Token requireActiveToken(String jti, TokenType expectedType) {
        Token stored = tokenRepository.findByJti(jti)
                .orElseThrow(() -> new InvalidTokenException("Token is not registered in database"));

        if (stored.getTokenType() != expectedType) {
            throw new InvalidTokenException("Token type mismatch");
        }
        if (!stored.isUsable()) {
            throw new InvalidTokenException("Token has been revoked or expired");
        }
        return stored;
    }

    @Transactional
    public void revokeTokenEntity(Token token) {
        token.setRevoked(true);
        token.setExpired(true);
        tokenRepository.save(token);
    }

    @Transactional
    public void revokeByRawToken(String rawToken, String expectedSubject) {
        JWTClaimsSet claims = jwtService.parseAndVerifyAllowExpired(rawToken);
        if (expectedSubject != null && !expectedSubject.equals(claims.getSubject())) {
            throw new InvalidTokenException("Token does not belong to the authenticated user");
        }

        Token stored = tokenRepository.findByJti(claims.getJWTID())
                .orElseThrow(() -> new InvalidTokenException("Token not found in database"));
        revokeTokenEntity(stored);
    }

    @Transactional
    public int revokeAllUserTokens(User user) {
        List<Token> validTokens = tokenRepository.findAllByUserIdAndRevokedFalseAndExpiredFalse(user.getId());
        if (validTokens.isEmpty()) {
            return 0;
        }
        validTokens.forEach(token -> {
            token.setRevoked(true);
            token.setExpired(true);
        });
        tokenRepository.saveAll(validTokens);
        return validTokens.size();
    }

    public List<TokenInfoResponse> getUserTokens(User user) {
        return tokenRepository.findAllByUserIdOrderByCreatedAtDesc(user.getId())
                .stream()
                .map(TokenInfoResponse::from)
                .toList();
    }
}
