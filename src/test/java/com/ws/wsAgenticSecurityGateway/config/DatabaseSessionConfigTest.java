package com.ws.wsAgenticSecurityGateway.config;

import com.ws.azureAdIntegration.OlderModuleProbe;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound.A2aInboundController;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.boot.autoconfigure.web.servlet.error.BasicErrorController;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.AsyncHandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.resource.ResourceHttpRequestHandler;

import java.lang.reflect.Method;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Only an older module's request keeps its database session; the gateway's own and Spring's never do. */
class DatabaseSessionConfigTest {

    private final MockHttpServletRequest request = new MockHttpServletRequest();
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    private static HandlerMethod handledBy(Class<?> controller) {
        Method first = Arrays.stream(controller.getDeclaredMethods()).filter(m -> !m.isSynthetic()).findFirst()
                .orElseThrow();
        return new HandlerMethod(mock(controller), first);
    }

    @Test
    @DisplayName("who answers decides it: an older module's controller, not the gateway's, Spring's or a file")
    void whoAnswers() {
        assertThat(DatabaseSessionConfig.isOlderModule(handledBy(OlderModuleProbe.class))).isTrue();
        assertThat(DatabaseSessionConfig.isOlderModule(handledBy(A2aInboundController.class))).isFalse();
        assertThat(DatabaseSessionConfig.isOlderModule(handledBy(BasicErrorController.class))).isFalse();
        assertThat(DatabaseSessionConfig.isOlderModule(new ResourceHttpRequestHandler())).isFalse();
        assertThat(DatabaseSessionConfig.isOlderModule(null)).isFalse();
    }

    @Test
    @DisplayName("an older module's request goes through the session's every step; the gateway's through none")
    void everyStep() throws Exception {
        AsyncHandlerInterceptor session = mock(AsyncHandlerInterceptor.class);
        when(session.preHandle(any(), any(), any())).thenReturn(true);
        DatabaseSessionConfig.OlderModulesOnly only = new DatabaseSessionConfig.OlderModulesOnly(session);

        HandlerMethod own = handledBy(A2aInboundController.class);
        assertThat(only.preHandle(request, response, own)).as("the request goes on").isTrue();
        only.postHandle(request, response, own, null);
        only.afterConcurrentHandlingStarted(request, response, own);
        only.afterCompletion(request, response, own, null);
        verifyNoInteractions(session);

        HandlerMethod older = handledBy(OlderModuleProbe.class);
        assertThat(only.preHandle(request, response, older)).isTrue();
        only.postHandle(request, response, older, null);
        only.afterConcurrentHandlingStarted(request, response, older);
        only.afterCompletion(request, response, older, null);
        verify(session).preHandle(request, response, older);
        verify(session).postHandle(request, response, older, null);
        verify(session).afterConcurrentHandlingStarted(request, response, older);
        verify(session).afterCompletion(request, response, older, null);
    }

    @Test
    @DisplayName("without a database (the web layer alone) it adds nothing and stops nothing")
    void withoutADatabase() {
        DatabaseSessionConfig config = new DatabaseSessionConfig(new DefaultListableBeanFactory()
                .getBeanProvider(jakarta.persistence.EntityManagerFactory.class));
        assertThatCode(() -> config.addInterceptors(new InterceptorRegistry())).doesNotThrowAnyException();
    }
}
