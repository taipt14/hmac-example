package com.example.hmac.dto;

import lombok.Builder;
import lombok.Getter;

import java.math.BigDecimal;
import java.time.Instant;

@Getter
@Builder
public class PaymentResponse {

    private String     orderId;
    private BigDecimal amount;
    private String     status;
    private String     message;
    private Instant    processedAt;
}
