package com.ws.wsAgenticSecurityGateway.config;

import jakarta.persistence.EntityManagerFactory;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Configuration;
import org.springframework.orm.jpa.support.OpenEntityManagerInViewInterceptor;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.AsyncHandlerInterceptor;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.handler.WebRequestHandlerInterceptorAdapter;

/**
 * Which web requests keep one database session, and with it one connection, until their answer is written.
 *
 * <p>The gateway's own don't ({@code spring.jpa.open-in-view} is off). A request here can wait minutes for another
 * agent or a tool server, and the agent it waits for needs the gateway too. With the session kept, ten waiting requests
 * held all ten connections, so everything else stood still until it timed out. Now each read and each transaction has a
 * connection only for as long as it runs.
 *
 * <p>The older modules in this application (Azure resources, Kubernetes access, certificates and the rest) follow links
 * between records while they write an answer, which needs the session. Their requests keep it, through the interceptor
 * that setting would have used for all of them.
 */
@Configuration
public class DatabaseSessionConfig implements WebMvcConfigurer {

    private static final String APPLICATION = "com.ws.";
    private static final String GATEWAY = "com.ws.wsAgenticSecurityGateway.";

    private final ObjectProvider<EntityManagerFactory> entityManagers;

    public DatabaseSessionConfig(ObjectProvider<EntityManagerFactory> entityManagers) {
        this.entityManagers = entityManagers;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        // Without a database (a test of the web layer alone) there's no session to keep.
        entityManagers.ifAvailable(factory -> {
            OpenEntityManagerInViewInterceptor session = new OpenEntityManagerInViewInterceptor();
            session.setEntityManagerFactory(factory);
            registry.addInterceptor(new OlderModulesOnly(new WebRequestHandlerInterceptorAdapter(session)));
        });
    }

    /** Whether one of the older modules answers the request: application code outside the gateway's own package. */
    static boolean isOlderModule(Object handler) {
        if (!(handler instanceof HandlerMethod method)) {
            return false;
        }
        String answeredBy = method.getBeanType().getName();
        return answeredBy.startsWith(APPLICATION) && !answeredBy.startsWith(GATEWAY);
    }

    /** Hands a request on to {@code session} only when an older module answers it. */
    record OlderModulesOnly(AsyncHandlerInterceptor session) implements AsyncHandlerInterceptor {

        @Override
        public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
                throws Exception {
            return !isOlderModule(handler) || session.preHandle(request, response, handler);
        }

        @Override
        public void postHandle(HttpServletRequest request, HttpServletResponse response, Object handler,
                               ModelAndView modelAndView) throws Exception {
            if (isOlderModule(handler)) {
                session.postHandle(request, response, handler, modelAndView);
            }
        }

        @Override
        public void afterCompletion(HttpServletRequest request, HttpServletResponse response, Object handler,
                                    Exception ex) throws Exception {
            if (isOlderModule(handler)) {
                session.afterCompletion(request, response, handler, ex);
            }
        }

        @Override
        public void afterConcurrentHandlingStarted(HttpServletRequest request, HttpServletResponse response,
                                                   Object handler) throws Exception {
            if (isOlderModule(handler)) {
                session.afterConcurrentHandlingStarted(request, response, handler);
            }
        }
    }
}
