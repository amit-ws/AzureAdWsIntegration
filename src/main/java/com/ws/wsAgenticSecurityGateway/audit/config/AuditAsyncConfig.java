package com.ws.wsAgenticSecurityGateway.audit.config;

import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.time.Instant;
import java.util.concurrent.Executor;

@Configuration
@EnableAsync
@Slf4j
public class AuditAsyncConfig {

    @Bean(name = "auditExecutor")
    public Executor auditExecutor(AuditGapTracker gaps) {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(4);
        executor.setMaxPoolSize(16);
        executor.setQueueCapacity(2000);
        executor.setThreadNamePrefix("gw-audit-");
        executor.setKeepAliveSeconds(60);
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(30);
        // A full queue loses the record: it is counted with its tenant and time, so a report covering that time warns
        // that its records may be incomplete (AuditGapTracker).
        executor.setRejectedExecutionHandler((r, e) -> {
            gaps.noteDropped(AuditGapTracker.Reason.QUEUE_FULL, r instanceof Tagged t ? t.tenant() : null,
                    Instant.now());
            log.error("Audit executor rejected task — queue full. Consider increasing capacity.");
        });
        // Propagate the caller's MDC (traceId / correlationId) AND tenant into the async audit thread so persisted
        // audit rows and audit-thread logs carry the same request trace and tenant as the orchestration that fired
        // them. The tenant is a plain ThreadLocal (TenantContext) that does not cross the async boundary on its own;
        // without it, a request-scoped audit write resolves its tenant on the worker thread — where TenantContext is
        // empty — and falls back to "system", which then hides the row from tenant-scoped reads (e.g. egress
        // reprocess looks the response body up by the request's own tenant). Snapshotting it here — exactly as MDC is
        // snapshotted — keeps the existing tenant model intact; nothing else about tenant resolution changes.
        executor.setTaskDecorator(runnable -> {
            java.util.Map<String, String> mdc = org.slf4j.MDC.getCopyOfContextMap();
            String tenant = TenantContext.get();
            String rowTenant = tenant != null ? tenant : mdc != null ? mdc.get("wsTenant") : null;
            return new Tagged(rowTenant, () -> {
                java.util.Map<String, String> previousMdc = org.slf4j.MDC.getCopyOfContextMap();
                String previousTenant = TenantContext.get();
                if (mdc != null) {
                    org.slf4j.MDC.setContextMap(mdc);
                } else {
                    org.slf4j.MDC.clear();
                }
                if (tenant != null) {
                    TenantContext.set(tenant);
                } else {
                    TenantContext.clear();
                }
                try {
                    runnable.run();
                } finally {
                    if (previousMdc != null) {
                        org.slf4j.MDC.setContextMap(previousMdc);
                    } else {
                        org.slf4j.MDC.clear();
                    }
                    if (previousTenant != null) {
                        TenantContext.set(previousTenant);
                    } else {
                        TenantContext.clear();
                    }
                }
            });
        });
        executor.initialize();
        log.info("MCP Audit async executor initialized [core={}, max={}, queue={}]",
                executor.getCorePoolSize(), executor.getMaxPoolSize(), executor.getQueueCapacity());
        return executor;
    }

    /** An audit write, with the tenant it was submitted under, so a write the full queue refuses is counted for it. */
    record Tagged(String tenant, Runnable work) implements Runnable {
        @Override
        public void run() {
            work.run();
        }
    }
}
