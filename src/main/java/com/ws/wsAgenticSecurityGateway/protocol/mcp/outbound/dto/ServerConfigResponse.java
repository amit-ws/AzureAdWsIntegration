package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.dto;

import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerLink;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class ServerConfigResponse {

    private UUID id;
    private String serverName;
    private String type;
    private String url;
    private Map<String, String> headers;
    private Map<String, Object> serverConfig;
    private Integer timeoutSeconds;
    private Boolean enabled;
    private Boolean autoConnect;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    private boolean connected;
    private String connectionSessionId;
    private LocalDateTime connectedAt;
    private int toolCount;
    private int resourceCount;
    private int promptCount;

    /**
     * The gateway's own reconnects of the server (engine plan section 19, Step 50): whether it is reconnecting it, or
     * waits for an admin, the last problem in plain words, and the last reconnect. Null when there is nothing to show.
     */
    private ToolServerLink link;
}
