package com.ws.wsAgenticSecurityGateway.protocol.readiness;

import com.ws.wsAgenticSecurityGateway.security.ProtocolRouteRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.security.SecurityProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Puts the doors' readiness check in front of every request (engine plan section 19, Step 49). */
@Configuration
@Slf4j
public class DoorReadinessConfig {

    /**
     * Ahead of the sign-in check (Spring Security's filters run at {@link SecurityProperties#DEFAULT_FILTER_ORDER}): a
     * request the doors can't take yet goes no further, so it is never refused as a sign-in problem while the gateway
     * starts.
     */
    static final int ORDER = SecurityProperties.DEFAULT_FILTER_ORDER - 10;

    @Bean
    public FilterRegistrationBean<DoorReadinessFilter> doorReadinessFilterRegistration(DoorReadiness readiness,
                                                                                       ProtocolRouteRegistry doors) {
        FilterRegistrationBean<DoorReadinessFilter> registration =
                new FilterRegistrationBean<>(new DoorReadinessFilter(readiness, doors));
        // Every request: the filter asks the route registry which ones are a door's, as the sign-in check does.
        registration.addUrlPatterns("/*");
        registration.setOrder(ORDER);
        registration.setName("doorReadinessFilter");
        log.info("Door readiness check registered: the protocol doors answer 'starting' until the gateway is ready");
        return registration;
    }
}
