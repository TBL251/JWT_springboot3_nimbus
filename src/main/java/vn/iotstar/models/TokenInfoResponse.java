package vn.iotstar.models;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.TokenType;

import java.util.Date;

@Builder
@AllArgsConstructor
@NoArgsConstructor
@Data
public class TokenInfoResponse {

    private Long id;
    private String jti;
    private TokenType tokenType;
    private boolean revoked;
    private boolean expired;
    private Date createdAt;
    private Date expiresAt;

    public static TokenInfoResponse from(Token token) {
        return TokenInfoResponse.builder()
                .id(token.getId())
                .jti(token.getJti())
                .tokenType(token.getTokenType())
                .revoked(token.isRevoked())
                .expired(token.isExpired())
                .createdAt(token.getCreatedAt())
                .expiresAt(token.getExpiresAt())
                .build();
    }
}
