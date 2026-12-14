package vn.iotstar.services;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import vn.iotstar.entity.TokenType;
import vn.iotstar.exceptions.InvalidTokenException;
import vn.iotstar.exceptions.TokenExpiredException;

import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

@Service
public class JwtService {

    public static final String CLAIM_TOKEN_TYPE = "type";

    @Value("${security.jwt.secret-key}")
    private String secretKey;

    @Value("${security.jwt.issuer:jwt-springboot3}")
    private String issuer;

    @Value("${security.jwt.expiration-time}")
    private long jwtExpiration;

    @Value("${security.jwt.refresh-expiration-time}")
    private long refreshExpiration;

    private JWSSigner signer;
    private JWSVerifier verifier;

    @PostConstruct
    void init() throws JOSEException {
        byte[] keyBytes = decodeSecretKey(secretKey);
        if (keyBytes.length < 32) {
            throw new IllegalStateException("HS256 secret key must be at least 256 bits (32 bytes)");
        }
        this.signer = new MACSigner(keyBytes);
        this.verifier = new MACVerifier(keyBytes);
    }

    public String generateAccessToken(UserDetails userDetails) {
        return generateAccessToken(new HashMap<>(), userDetails);
    }

    public String generateAccessToken(Map<String, Object> extraClaims, UserDetails userDetails) {
        return buildToken(extraClaims, userDetails, TokenType.ACCESS, jwtExpiration);
    }

    public String generateRefreshToken(UserDetails userDetails) {
        return buildToken(new HashMap<>(), userDetails, TokenType.REFRESH, refreshExpiration);
    }

    public long getExpirationTime() {
        return jwtExpiration;
    }

    public long getRefreshExpirationTime() {
        return refreshExpiration;
    }

    public JWTClaimsSet parseAndVerify(String token) {
        return verifyAndExtractClaims(token, false);
    }

    public JWTClaimsSet parseAndVerifyAllowExpired(String token) {
        return verifyAndExtractClaims(token, true);
    }

    public String extractUsername(String token) {
        return parseAndVerify(token).getSubject();
    }

    public String extractJti(String token) {
        return parseAndVerify(token).getJWTID();
    }

    public Date extractExpiration(String token) {
        return parseAndVerify(token).getExpirationTime();
    }

    public TokenType extractTokenType(JWTClaimsSet claims) {
        try {
            String rawType = claims.getStringClaim(CLAIM_TOKEN_TYPE);
            return TokenType.valueOf(rawType);
        } catch (Exception ex) {
            throw new InvalidTokenException("Invalid or missing JWT token type claim", ex);
        }
    }

    public boolean isTokenValid(String token, UserDetails userDetails, TokenType expectedType) {
        JWTClaimsSet claims = parseAndVerify(token);
        return claims.getSubject() != null
                && claims.getSubject().equals(userDetails.getUsername())
                && expectedType == extractTokenType(claims);
    }

    public String buildToken(
            Map<String, Object> extraClaims,
            UserDetails userDetails,
            TokenType tokenType,
            long expirationMillis
    ) {
        try {
            Date now = new Date();
            Date expiry = new Date(now.getTime() + expirationMillis);

            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256)
                    .type(JOSEObjectType.JWT)
                    .build();

            JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                    .subject(userDetails.getUsername())
                    .issuer(issuer)
                    .jwtID(UUID.randomUUID().toString())
                    .issueTime(now)
                    .expirationTime(expiry)
                    .claim(CLAIM_TOKEN_TYPE, tokenType.name());

            if (extraClaims != null) {
                extraClaims.forEach(claimsBuilder::claim);
            }

            SignedJWT signedJWT = new SignedJWT(header, claimsBuilder.build());
            signedJWT.sign(signer);
            return signedJWT.serialize();
        } catch (JOSEException ex) {
            throw new IllegalStateException("Failed to sign JWT token with Nimbus", ex);
        }
    }

    private JWTClaimsSet verifyAndExtractClaims(String token, boolean allowExpired) {
        if (token == null || token.isBlank()) {
            throw new InvalidTokenException("JWT token must not be empty");
        }
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);

            // Enforce expected HS256 algorithm to prevent alg=none or algorithm confusion attacks.
            if (!JWSAlgorithm.HS256.equals(signedJWT.getHeader().getAlgorithm())) {
                throw new InvalidTokenException("Unsupported JWT signing algorithm");
            }

            if (!signedJWT.verify(verifier)) {
                throw new InvalidTokenException("The JWT signature is invalid");
            }

            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();
            Date expirationTime = claims.getExpirationTime();
            if (expirationTime == null) {
                throw new InvalidTokenException("The JWT token has no expiration claim");
            }
            if (!allowExpired && expirationTime.before(new Date())) {
                throw new TokenExpiredException("The JWT token has expired");
            }
            if (claims.getJWTID() == null || claims.getJWTID().isBlank()) {
                throw new InvalidTokenException("The JWT token is missing jti claim");
            }
            return claims;
        } catch (ParseException ex) {
            throw new InvalidTokenException("Invalid JWT token format", ex);
        } catch (JOSEException ex) {
            throw new InvalidTokenException("The JWT signature is invalid", ex);
        }
    }

    private byte[] decodeSecretKey(String key) {
        try {
            byte[] decoded = Base64.getDecoder().decode(key);
            if (decoded.length >= 32) {
                return decoded;
            }
        } catch (IllegalArgumentException ignored) {
            // Fall through to UTF-8 bytes if secret is not Base64-encoded.
        }
        return key.getBytes(StandardCharsets.UTF_8);
    }
}
