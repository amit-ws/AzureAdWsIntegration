package com.ws.wsAgenticSecurityGateway.security;

import org.apache.catalina.valves.RemoteIpValve;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.web.ServerProperties;
import org.springframework.boot.autoconfigure.web.embedded.TomcatWebServerFactoryCustomizer;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.web.embedded.tomcat.TomcatServletWebServerFactory;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The gateway alone decides which forwarded addresses to believe ({@link ClientAddress}, from
 * {@code ws.gateway.trusted-proxies}). On Kubernetes, Spring Boot otherwise adds Tomcat's own forwarded-address
 * handling, which rewrites the client's address before the gateway sees it and trusts any private-network address as a
 * proxy, so a caller inside the cluster could write the address its requests are recorded and decided under (M1 final
 * review).
 */
class ForwardedHeadersSettingTest {

    @Test
    @DisplayName("on Kubernetes, the gateway's own settings add no Tomcat forwarded-address handling")
    void noTomcatForwardedAddressHandlingOnKubernetes() throws Exception {
        MockEnvironment environment = new MockEnvironment();
        for (PropertySource<?> source : new YamlPropertySourceLoader()
                .load("application", new ClassPathResource("application.yml"))) {
            environment.getPropertySources().addLast(source);
        }
        environment.setProperty("spring.main.cloud-platform", "kubernetes");
        ServerProperties server = Binder.get(environment).bind("server", ServerProperties.class).get();
        TomcatServletWebServerFactory tomcat = new TomcatServletWebServerFactory();

        new TomcatWebServerFactoryCustomizer(environment, server).customize(tomcat);

        assertThat(tomcat.getEngineValves()).noneMatch(RemoteIpValve.class::isInstance);
    }
}
