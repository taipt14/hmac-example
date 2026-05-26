package com.example.hmac.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Positive;
import lombok.Getter;
import lombok.Setter;

import java.math.BigDecimal;

@Getter
@Setter
public class PaymentRequest {

    @NotBlank(message = "orderId is required")
    private String orderId;

    @Positive(message = "amount must be a positive number")
    private BigDecimal amount;
}
