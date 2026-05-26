package com.example.hmac.filter;

import com.example.hmac.config.HmacProperties;
import com.example.hmac.constant.HmacConstants;
import com.example.hmac.exception.HmacAuthException;
import com.example.hmac.util.HmacUtil;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Servlet filter that enforces HMAC-SHA256 authentication on every request.
 *
 * Authentication flow:
 *   1. Extract x-client-id, x-timestamp, x-signature from headers.
 *   2. Validate timestamp is within tolerance window.
 *   3. Look up secretKey by clientId.
 *   4. Reconstruct raw data: METHOD\nURI\nTIMESTAMP\nBODY
 *   5. Compute expected signature and compare with provided one.
 *   6. Pass to controller if valid; write 401 JSON if not.
 *
 * Registered for /api/* only (see HmacFilterConfig).
 */
@Slf4j
@RequiredArgsConstructor
public class HmacAuthenticationFilter extends OncePerRequestFilter {

    private final HmacProperties hmacProperties;
    private final HmacUtil       hmacUtil;
    private final ObjectMapper   objectMapper;

    // ── Filter entry point ────────────────────────────────────────────────────

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {

        // Wrap to allow body re-read by the controller after we consume it here
        CachedBodyHttpServletRequest cached = new CachedBodyHttpServletRequest(request);

        try {
            authenticate(cached);
            chain.doFilter(cached, response);    // pass wrapped request downstream

        } catch (HmacAuthException ex) {
            // Filter runs outside Spring MVC – @RestControllerAdvice won't catch this.
            // Write the 401 response directly.
            writeUnauthorized(response, ex);
        }
    }

    // ── Authentication steps ──────────────────────────────────────────────────

    private void authenticate(CachedBodyHttpServletRequest request) {
        // Step 1 – extract required headers
        String clientId  = requireHeader(request, HmacConstants.HEADER_CLIENT_ID,
                                         "MISSING_CLIENT_ID",  "Missing x-client-id header");
        String timestamp = requireHeader(request, HmacConstants.HEADER_TIMESTAMP,
                                         "MISSING_TIMESTAMP",  "Missing x-timestamp header");
        String signature = requireHeader(request, HmacConstants.HEADER_SIGNATURE,
                                         "MISSING_SIGNATURE",  "Missing x-signature header");

        // Step 2 – timestamp replay prevention
        validateTimestamp(timestamp);

        // Step 3 – resolve secret by clientId
        String secretKey = resolveSecretKey(clientId);

        // Step 4 – reconstruct raw data
        String body    = new String(request.getCachedBody(), StandardCharsets.UTF_8);
        String rawData = hmacUtil.buildRawData(
            request.getMethod(),
            request.getRequestURI(),
            timestamp,
            body
        );

        log.debug("HMAC verify | client={} method={} uri={} ts={}",
                  clientId, request.getMethod(), request.getRequestURI(), timestamp);
        log.debug("rawData:\n{}", rawData);

        // Step 5 – compare signatures
        if (!hmacUtil.verifySignature(rawData, secretKey, signature)) {
            throw new HmacAuthException("INVALID_SIGNATURE",
                "HMAC signature verification failed");
        }

        log.debug("HMAC OK | client={}", clientId);
    }

    // ── Validation helpers ────────────────────────────────────────────────────

    private String requireHeader(HttpServletRequest request,
                                 String headerName,
                                 String errorCode,
                                 String errorMessage) {
        String value = request.getHeader(headerName);
        if (!StringUtils.hasText(value)) {
            throw new HmacAuthException(errorCode, errorMessage);
        }
        return value.trim();
    }

    private void validateTimestamp(String timestamp) {
        long requestEpoch;
        try {
            requestEpoch = Long.parseLong(timestamp);
        } catch (NumberFormatException e) {
            throw new HmacAuthException("INVALID_TIMESTAMP_FORMAT",
                "x-timestamp must be a Unix epoch in seconds (e.g. 1716700000)");
        }

        long now  = Instant.now().getEpochSecond();
        long diff = Math.abs(now - requestEpoch);

        if (diff > hmacProperties.getTimestampToleranceSeconds()) {
            throw new HmacAuthException("TIMESTAMP_EXPIRED",
                String.format("Request timestamp too old or too far in the future. " +
                              "Diff=%ds, max=%ds", diff,
                              hmacProperties.getTimestampToleranceSeconds()));
        }
    }

    private String resolveSecretKey(String clientId) {
        String secretKey = hmacProperties.getClientSecretMap().get(clientId);
        if (secretKey == null) {
            // Do not reveal which clients exist – return a generic error
            throw new HmacAuthException("UNKNOWN_CLIENT",
                "Authentication failed: unknown client");
        }
        return secretKey;
    }

    // ── Error response writer ─────────────────────────────────────────────────

    private void writeUnauthorized(HttpServletResponse response,
                                   HmacAuthException ex) throws IOException {
        log.warn("HMAC authentication failed: [{}] {}", ex.getErrorCode(), ex.getMessage());

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("timestamp", Instant.now().toString());
        body.put("status",    401);
        body.put("error",     "Unauthorized");
        body.put("code",      ex.getErrorCode());
        body.put("message",   ex.getMessage());

        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write(objectMapper.writeValueAsString(body));
    }
}
