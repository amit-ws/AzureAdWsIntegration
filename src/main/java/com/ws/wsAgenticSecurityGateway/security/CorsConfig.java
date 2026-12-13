package com.ws.wsAgenticSecurityGateway.security;

import com.ws.wsAgenticSecurityGateway.common.interceptor.TenantInterceptor;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminProperties;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminRoutes;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Which browser pages may call the gateway's APIs, and the tenant interceptor.
 *
 * <p>The admin routes come first (the first matching rule wins): only the dashboard's address may call them, with
 * exactly the headers the dashboard sends, no cookies, and the {@code ETag} and {@code WWW-Authenticate} answers
 * readable so the dashboard can send a change against the version it read and sign in again when asked. Every other
 * API keeps the open rule it has today.
 */
@Configuration
public class CorsConfig implements WebMvcConfigurer {

    private final TenantInterceptor tenantInterceptor;
    private final AdminProperties adminProperties;

    public CorsConfig(TenantInterceptor tenantInterceptor, AdminProperties adminProperties) {
        this.tenantInterceptor = tenantInterceptor;
        this.adminProperties = adminProperties;
    }

    @Override
    public void addCorsMappings(CorsRegistry registry) {
        String[] adminOrigins = adminProperties.getAllowedOrigins().toArray(String[]::new);
        for (String path : AdminRoutes.CORS_PATHS) {
            registry.addMapping(path)
                    .allowedOrigins(adminOrigins)
                    .allowedMethods("GET", "PUT", "POST", "DELETE", "OPTIONS")
                    .allowedHeaders("Authorization", "Content-Type", "If-Match", "X-Request-Id",
                            TenantInterceptor.TENANT_HEADER)
                    .exposedHeaders("ETag", "WWW-Authenticate", "Content-Disposition")
                    .allowCredentials(false)
                    .maxAge(600);
        }
        registry.addMapping("/api/**")
                .allowedOrigins("*")
                .allowedMethods("GET", "POST", "PUT", "DELETE", "OPTIONS")
                .allowedHeaders("*")
                .maxAge(3600);
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(tenantInterceptor)
                .addPathPatterns("/api/admin/**")
                .addPathPatterns("/api/mcp/**");
    }
}
