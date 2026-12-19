package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.controller.McpClientController;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.Ordered;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;

/**
 * Closes the dashboard's side doors while task checks are on (intent-authZ MVP, piece 14). The dashboard's direct
 * endpoints under {@code /api/mcp} could run any tool on a connected server, and read any resource, with the server's
 * own credentials and no decision at all: no request, no check, no hold. While task checks are on they answer 403 in
 * plain words before the request body is even read, nothing reaches the server, and the attempt is recorded
 * ({@code INTENT_SIDE_DOOR_REFUSED}, never the call's inputs).
 *
 * <p>Loads in every state (M0b step 5) and follows the strictest state any tenant is in, read on each call, so a
 * switch needs no restart: Off lets the call through as before; Watch only lets it through too, and records that On
 * would have refused it ({@code INTENT_SIDE_DOOR_WATCHED}); On refuses it.
 * The dashboard's own calls name their tenant in a header rather than a sign-in, so the strictest state is the safe
 * reading. With no state source (a bare test), it acts as On.
 *
 * <p>Default-deny under {@code /api/mcp/**}: only the handlers that make no server run anything stay open (listing,
 * status, session info, disconnect, health); any other application handler mapped there is refused until someone
 * classifies it. Spring's own handlers (CORS preflight, OPTIONS) pass. Registered after the tenant check, so a call
 * with no tenant still gets its 400 first; as an MVC interceptor the refusal keeps the CORS headers, so the dashboard
 * can show the sentence.
 */
@Slf4j
@Component
public class PlaygroundSideDoorGuard implements HandlerInterceptor, WebMvcConfigurer {

    /** {@link McpClientController} handlers that make no tool server run anything. */
    static final Set<String> OPEN = Set.of("listServers", "getServerStatus", "listTools", "listResources",
            "listPrompts", "printSessionInfo", "disconnectServer", "disconnectAll", "health");
    static final String TOOL = "callTool";
    static final String RESOURCE = "readResource";

    static final String TOOL_RUN_OFF = "Running a tool directly from the dashboard is switched off while task checks "
            + "are on. Tools run only as checked steps of a person's request.";
    static final String RESOURCE_READ_OFF = "Reading a resource directly from the dashboard is switched off while "
            + "task checks are on. Resources are read only as checked steps of a person's request.";
    static final String ACTION_OFF = "This dashboard action is switched off while task checks are on.";

    private static final ObjectMapper JSON = new ObjectMapper();

    private final GatewayAuditService audit;
    private final ClientAddress clientAddress;
    /** Repeated refusals are counted into one record a minute (Step 51). */
    private final SideDoorRefusals refusals;
    private volatile IntentModeSource modes;

    public PlaygroundSideDoorGuard(GatewayAuditService audit, ClientAddress clientAddress) {
        this(audit, clientAddress, new SideDoorRefusals(audit));
    }

    @Autowired
    public PlaygroundSideDoorGuard(GatewayAuditService audit, ClientAddress clientAddress,
                                   SideDoorRefusals refusals) {
        this.audit = audit;
        this.clientAddress = clientAddress;
        this.refusals = refusals;
        log.info("Dashboard side-door guard loaded: direct tool runs and resource reads are refused while task "
                + "checks are on");
    }

    @Autowired(required = false)
    public void setIntentModeSource(IntentModeSource modes) {
        this.modes = modes;
    }

    /** The state the side doors follow: the strictest any tenant is in; On when no source is known. */
    private IntentMode state() {
        IntentModeSource source = modes;
        if (source == null) {
            return IntentMode.ON;
        }
        try {
            IntentMode strictest = source.strictest();
            return strictest != null ? strictest : IntentMode.ON;
        } catch (RuntimeException e) {
            log.warn("Side door: the intent state couldn't be read ({}); refusing", e.getClass().getSimpleName());
            return IntentMode.ON;
        }
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        // After the tenant check (registered with the default order 0), so a call with no tenant still gets its 400.
        registry.addInterceptor(this).addPathPatterns("/api/mcp/**").order(Ordered.LOWEST_PRECEDENCE);
    }

    @Override
    public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) throws IOException {
        if (!(handler instanceof HandlerMethod hm) || !isApplicationHandler(hm)) {
            return true; // CORS preflight, Spring's own OPTIONS handler, static resources
        }
        String action = hm.getMethod().getName();
        boolean ours = McpClientController.class.isAssignableFrom(hm.getBeanType());
        if (ours && OPEN.contains(action)) {
            return true;
        }
        IntentMode state = state();
        if (!state.readsRequest()) {
            return true; // Off: the dashboard's direct calls work as before
        }
        boolean tool = ours && TOOL.equals(action);
        boolean resource = ours && RESOURCE.equals(action);

        Map<?, ?> vars = req.getAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE) instanceof Map<?, ?> m
                ? m : Map.of();
        String server = vars.get("serverName") instanceof String s ? s : null;
        String name = resource ? req.getParameter("uri") : (vars.get("toolName") instanceof String t ? t : null);
        if (!state.enforces()) {
            // Watch only: the call goes ahead as in Off, recorded as one On would have refused (never its inputs).
            try {
                audit.auditIntentSideDoorWatched(TenantContext.get(), server, name,
                        tool ? "TOOL" : resource ? "RESOURCE" : null,
                        tool ? "tools/call" : resource ? "resources/read" : action,
                        clientAddress.of(req), req.getHeader("Origin"));
            } catch (RuntimeException e) {
                log.warn("Side door: the watched call couldn't be recorded ({})", e.getClass().getSimpleName());
            }
            log.info("Side door watched: a dashboard {} went ahead in Watch only (On would refuse it)",
                    tool ? "tool run" : resource ? "resource read" : "action");
            return true;
        }
        String tenant = TenantContext.get();
        String address = clientAddress.of(req);
        String type = tool ? "TOOL" : resource ? "RESOURCE" : null;
        String operation = tool ? "tools/call" : resource ? "resources/read" : action;
        // The first refusal from this caller this minute is recorded and logged in full; the rest of the minute's are
        // counted into one record when the minute ends, so a script calling in a loop can't fill the records (Step 51).
        boolean first;
        try {
            first = refusals.refused(tenant, address, type, operation,
                    name == null ? null : (server != null ? server + "/" : "") + name);
        } catch (RuntimeException e) {
            first = true; // never lose the record of a refusal to a counting fault
        }
        if (first) {
            try {
                audit.auditIntentSideDoorRefused(tenant, server, name, type, operation, address,
                        req.getHeader("Origin"));
            } catch (RuntimeException e) {
                log.warn("Side door: the refusal couldn't be recorded ({})", e.getClass().getSimpleName());
            }
            // Values from the URL are the caller's: they go only into the (cut) record, never into the log.
            log.warn("Side door closed: a dashboard {} was refused (task checks are on; more like it this minute are"
                    + " counted into one record)", tool ? "tool run" : resource ? "resource read" : "action");
        } else {
            log.debug("Side door closed: a repeated dashboard {} was refused and counted",
                    tool ? "tool run" : resource ? "resource read" : "action");
        }

        res.setStatus(HttpServletResponse.SC_FORBIDDEN);
        res.setContentType(MediaType.APPLICATION_JSON_VALUE);
        res.setCharacterEncoding(StandardCharsets.UTF_8.name());
        res.getWriter().write(JSON.writeValueAsString(Map.of("error",
                tool ? TOOL_RUN_OFF : resource ? RESOURCE_READ_OFF : ACTION_OFF)));
        return false; // before the body is bound: nothing is read and nothing reaches the server
    }

    /** A handler written in this application (Spring's own handlers, such as the OPTIONS one, are not). */
    private static boolean isApplicationHandler(HandlerMethod hm) {
        return hm.getBeanType().getName().startsWith("com.ws.");
    }
}
