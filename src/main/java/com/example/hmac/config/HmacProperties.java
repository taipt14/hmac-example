package com.example.hmac.config;

import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Binds hmac.* from application.yml.
 * clientSecretMap is built once at startup for O(1) lookup per request.
 */
@Getter
@Setter
@Component
@ConfigurationProperties(prefix = "hmac")
public class HmacProperties {

    /** Max allowed clock skew between client and server (seconds). */
    private long timestampToleranceSeconds = 300;

    /** List of registered client credentials. */
    private List<ClientConfig> clients;

    /** Precomputed map: clientId → secretKey (built at startup). */
    private Map<String, String> clientSecretMap;

    @PostConstruct
    public void init() {
        if (clients == null || clients.isEmpty()) {
            clientSecretMap = Map.of();
            return;
        }
        clientSecretMap = clients.stream()
            .collect(Collectors.toUnmodifiableMap(
                ClientConfig::getClientId,
                ClientConfig::getSecretKey
            ));
    }

    // ── Inner config class ────────────────────────────────────────────────────

    @Getter
    @Setter
    public static class ClientConfig {
        private String clientId;
        private String secretKey;
    }
}
