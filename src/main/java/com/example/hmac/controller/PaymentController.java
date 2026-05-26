package com.example.hmac.controller;

import com.example.hmac.dto.PaymentRequest;
import com.example.hmac.dto.PaymentResponse;
import jakarta.validation.Valid;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;

/**
 * Payment endpoint – only reachable after HMAC authentication passes.
 */
@Slf4j
@RestController
@RequestMapping("/api")
public class PaymentController {

    @PostMapping("/payment")
    public ResponseEntity<PaymentResponse> processPayment(
            @Valid @RequestBody PaymentRequest request) {

        log.info("Processing payment | orderId={} amount={}", request.getOrderId(), request.getAmount());

        PaymentResponse response = PaymentResponse.builder()
            .orderId(request.getOrderId())
            .amount(request.getAmount())
            .status("SUCCESS")
            .message("Payment processed successfully")
            .processedAt(Instant.now())
            .build();

        return ResponseEntity.ok(response);
    }
}
