package com.example.hmac.config;

import com.example.hmac.filter.HmacAuthenticationFilter;
import com.example.hmac.util.HmacUtil;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Registers HmacAuthenticationFilter only for /api/* paths.
 * By NOT using @Component on the filter itself, we prevent Spring Boot
 * from auto-registering it for all URLs.
 */
@Configuration
public class HmacFilterConfig {

    @Bean
    public HmacAuthenticationFilter hmacAuthenticationFilter(
            HmacProperties hmacProperties,
            HmacUtil hmacUtil,
            ObjectMapper objectMapper) {
        return new HmacAuthenticationFilter(hmacProperties, hmacUtil, objectMapper);
    }

    @Bean
    public FilterRegistrationBean<HmacAuthenticationFilter> hmacFilterRegistration(
            HmacAuthenticationFilter filter) {
        FilterRegistrationBean<HmacAuthenticationFilter> registration = new FilterRegistrationBean<>();
        registration.setFilter(filter);
        registration.addUrlPatterns("/api/*");   // only guard API endpoints
        registration.setOrder(1);               // run before other filters
        registration.setName("hmacAuthFilter");
        return registration;
    }
}
