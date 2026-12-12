package com.ws.wsAgenticSecurityGateway.config;

import com.ws.wsAgenticSecurityGateway.intent.run.RunTagFilter;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.A2aTransportConfig;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Registers the run tag on the data-plane routes (M0b): order 2, right after the token is verified (order 1) and
 * before the MCP door's own checks (order 3), so the door's records carry the run of a token the gateway issued.
 */
@Configuration
public class RunFilterConfig {

    @Bean
    public FilterRegistrationBean<RunTagFilter> runTagFilterRegistration(StsJwtDecoder stsJwtDecoder) {
        FilterRegistrationBean<RunTagFilter> registration = new FilterRegistrationBean<>();
        registration.setFilter(new RunTagFilter(stsJwtDecoder));
        registration.addUrlPatterns("/mcp/*", "/stateless/mcp/*", A2aTransportConfig.A2A_DATA_PLANE_PREFIX);
        registration.setOrder(2);
        registration.setName("runTagFilter");
        return registration;
    }
}
