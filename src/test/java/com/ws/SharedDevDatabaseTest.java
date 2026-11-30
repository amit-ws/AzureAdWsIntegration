package com.ws;

import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.GatewayShutdownHook;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpClientInitializer;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRotationService;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * A full Spring test context on the local dev database, which a running gateway may be using at the same time.
 * Use it instead of a bare {@code @SpringBootTest}. It keeps the context away from that gateway's live state:
 * <ul>
 *   <li>no MCP client start-up or shutdown: both mark every tool-server session in the database disconnected,
 *       which knocks the running gateway's tool servers offline until they are reconnected;</li>
 *   <li>no startup sweep of agent sessions: it marks every live agent session disconnected;</li>
 *   <li>no scheduled STS key rotation (it would rotate a tenant's key in the shared table while the running
 *       gateway keeps signing with its cached one) and no session reaper;</li>
 *   <li>intent off: its startup marks a running gateway's in-flight approved runs as interrupted.</li>
 * </ul>
 * Tests still create and delete their own rows, under their own tenant names.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@SpringBootTest(properties = {
        "ws.gateway.intent.enabled=false",
        "ws.gateway.session.cleanup-on-startup=false",
        "ws.gateway.session.reaper-enabled=false"})
@MockBean({McpClientInitializer.class, GatewayShutdownHook.class, StsRotationService.class})
public @interface SharedDevDatabaseTest {
}
