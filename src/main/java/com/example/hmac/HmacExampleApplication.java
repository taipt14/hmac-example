package com.example.hmac;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties
public class HmacExampleApplication {

    public static void main(String[] args) {
        SpringApplication.run(HmacExampleApplication.class, args);
    }
}
