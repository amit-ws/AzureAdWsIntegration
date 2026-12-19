package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.controller;

import com.ws.wsAgenticSecurityGateway.intent.setup.CapabilityChecks;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;

import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.dto.ServerConfigRequest;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.dto.ServerConfigResponse;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.ServerConfigService;
import jakarta.validation.Valid;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;

@RestController
@RequestMapping("/api/admin/mcp-servers")
@Slf4j
public class ServerConfigController {

    private final ServerConfigService serverConfigService;
    private final CapabilityChecks checks;

    public ServerConfigController(ServerConfigService serverConfigService, CapabilityChecks checks) {
        this.serverConfigService = serverConfigService;
        this.checks = checks;
    }

    /**
     * When the server's lists were last read, whether that worked, and when they are read next by themselves (the
     * nightly check, engine plan Step 40).
     */
    @GetMapping("/{name}/checks")
    public ResponseEntity<?> checks(@PathVariable String name) {
        try {
            serverConfigService.getServerConfig(name);
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorMap(e.getMessage()));
        }
        return ResponseEntity.ok(checkView(checks.serverChecks(TenantContext.get(), name)));
    }

    /**
     * Check again (engine plan Step 40): reads the server's tools, resources and prompts again now, as its own change
     * notice would. Anything changed goes back to review. Says what came of it and when the next read is.
     */
    @PostMapping("/{name}/check")
    public ResponseEntity<?> checkAgain(@PathVariable String name) {
        log.info("POST /api/admin/mcp-servers/{}/check", name);
        return checks.checkServer(name)
                .<ResponseEntity<?>>map(r -> {
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("read", r.read());
                    out.put("problem", r.problem());
                    out.put("checks", checkView(r.checks()));
                    return ResponseEntity.ok(out);
                })
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(errorMap("Server '" + name + "' not found")));
    }

    /** The checks of a server or an agent, as the dashboard reads them. */
    public static Map<String, Object> checkView(CapabilityChecks.CheckView v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("lastCheckAt", v.lastCheckAt() == null ? null : v.lastCheckAt().toString());
        m.put("lastCheckTrigger", v.lastCheckTrigger());
        m.put("lastCheckOk", v.lastCheckOk());
        m.put("lastProblem", v.lastProblem());
        m.put("nextCheckAt", v.nextCheckAt() == null ? null : v.nextCheckAt().toString());
        m.put("nextCheckKind", v.nextCheckKind());
        return m;
    }

    @PostMapping
    public ResponseEntity<?> createServerConfig(@Valid @RequestBody ServerConfigRequest request) {
        try {
            ServerConfigResponse response = serverConfigService.createServerConfig(request);
            return ResponseEntity.status(HttpStatus.CREATED).body(response);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(errorMap(e.getMessage()));
        } catch (Exception e) {
            log.error("Error creating server config '{}': {}", request.getServerName(), e.getMessage());
            return ResponseEntity.internalServerError().body(errorMap(e.getMessage()));
        }
    }

    @GetMapping
    public ResponseEntity<List<ServerConfigResponse>> listServerConfigs() {
        List<ServerConfigResponse> configs = serverConfigService.listServerConfigs();
        return ResponseEntity.ok(configs);
    }

    @GetMapping("/{name}")
    public ResponseEntity<?> getServerConfig(@PathVariable String name) {
        try {
            ServerConfigResponse response = serverConfigService.getServerConfig(name);
            return ResponseEntity.ok(response);
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorMap(e.getMessage()));
        }
    }

    @PutMapping("/{name}")
    public ResponseEntity<?> updateServerConfig(@PathVariable String name,
                                                @Valid @RequestBody ServerConfigRequest request) {
        try {
            ServerConfigResponse response = serverConfigService.updateServerConfig(name, request);
            return ResponseEntity.ok(response);
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorMap(e.getMessage()));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(errorMap(e.getMessage()));
        } catch (Exception e) {
            log.error("Error updating server config '{}': {}", name, e.getMessage());
            return ResponseEntity.internalServerError().body(errorMap(e.getMessage()));
        }
    }

    @DeleteMapping("/{name}")
    public ResponseEntity<?> deleteServerConfig(@PathVariable String name) {
        try {
            serverConfigService.deleteServerConfig(name);
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("status", "ok");
            result.put("message", "Server config '" + name + "' deleted");
            return ResponseEntity.ok(result);
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorMap(e.getMessage()));
        } catch (Exception e) {
            log.error("Error deleting server config '{}': {}", name, e.getMessage());
            return ResponseEntity.internalServerError().body(errorMap(e.getMessage()));
        }
    }

    @PostMapping("/{name}/connect")
    public ResponseEntity<?> connectServer(@PathVariable String name) {
        try {
            serverConfigService.connectServer(name);
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("status", "ok");
            result.put("message", "Server '" + name + "' connected");
            return ResponseEntity.ok(result);
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorMap(e.getMessage()));
        } catch (IllegalStateException e) {
            return ResponseEntity.badRequest().body(errorMap(e.getMessage()));
        } catch (Exception e) {
            log.error("Error connecting server '{}': {}", name, e.getMessage());
            return ResponseEntity.internalServerError().body(errorMap(e.getMessage()));
        }
    }

    @PostMapping("/{name}/reconnect")
    public ResponseEntity<?> reconnectServer(@PathVariable String name) {
        try {
            serverConfigService.reconnectServer(name);
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("status", "ok");
            result.put("message", "Server '" + name + "' reconnected");
            return ResponseEntity.ok(result);
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorMap(e.getMessage()));
        } catch (IllegalStateException e) {
            return ResponseEntity.badRequest().body(errorMap(e.getMessage()));
        } catch (Exception e) {
            log.error("Error reconnecting server '{}': {}", name, e.getMessage());
            return ResponseEntity.internalServerError().body(errorMap(e.getMessage()));
        }
    }

    @PostMapping("/test")
    public ResponseEntity<?> testUnsavedConfig(@Valid @RequestBody ServerConfigRequest request) {
        try {
            return ResponseEntity.ok(serverConfigService.testConnection(request));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(errorMap(e.getMessage()));
        } catch (Exception e) {
            log.error("Error testing server config '{}': {}", request.getServerName(), e.getMessage());
            return ResponseEntity.internalServerError().body(errorMap(e.getMessage()));
        }
    }

    @PostMapping("/{name}/test")
    public ResponseEntity<?> testSavedConfig(@PathVariable String name) {
        try {
            return ResponseEntity.ok(serverConfigService.testConnection(name));
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorMap(e.getMessage()));
        } catch (Exception e) {
            log.error("Error testing server '{}': {}", name, e.getMessage());
            return ResponseEntity.internalServerError().body(errorMap(e.getMessage()));
        }
    }

    @PostMapping("/{name}/enable")
    public ResponseEntity<?> enableServer(@PathVariable String name) {
        return toggleEnabled(name, true);
    }

    @PostMapping("/{name}/disable")
    public ResponseEntity<?> disableServer(@PathVariable String name) {
        return toggleEnabled(name, false);
    }

    private ResponseEntity<?> toggleEnabled(String name, boolean enabled) {
        try {
            return ResponseEntity.ok(serverConfigService.setEnabled(name, enabled));
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(errorMap(e.getMessage()));
        } catch (Exception e) {
            log.error("Error toggling server '{}' enabled={}: {}", name, enabled, e.getMessage());
            return ResponseEntity.internalServerError().body(errorMap(e.getMessage()));
        }
    }

    private Map<String, Object> errorMap(String message) {
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("status", "error");
        error.put("message", message);
        return error;
    }
}
