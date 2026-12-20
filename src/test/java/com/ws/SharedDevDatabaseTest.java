package com.ws;

import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.GatewayShutdownHook;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpClientInitializer;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRotationService;
import org.junit.jupiter.api.Tag;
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
 *   <li>no intent background jobs: they would mark a running gateway's in-flight approved runs as interrupted;</li>
 *   <li>no intent state written for a tenant;</li>
 *   <li>nothing kept of what tool servers and agents declare (the setup records).</li>
 * </ul>
 * Tests still create and delete their own rows, under their own tenant names.
 * <p>
 * It uses the root key that gateway uses ({@code WS_GATEWAY_ROOT_KEY}, or the development key in its config folder):
 * the keys stored in that database open only with it, and the context refuses to start without it (build order
 * step 55).
 * <p>
 * Tagged {@value #TAG}: CI has no database, so it leaves these tests out ({@code -DexcludedGroups=shared-dev-db});
 * a plain {@code ./mvnw test} on a dev machine still runs them.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Tag(SharedDevDatabaseTest.TAG)
@SpringBootTest(properties = {
        "ws.gateway.intent.background-jobs=false",
        "ws.gateway.intent.setup.model.enabled=false",
        "ws.gateway.intent.setup.enabled=false",
        "ws.gateway.intent.mode-seed-writes=false",
        "ws.gateway.session.cleanup-on-startup=false",
        "ws.gateway.session.reaper-enabled=false"})
@MockBean({McpClientInitializer.class, GatewayShutdownHook.class, StsRotationService.class})
public @interface SharedDevDatabaseTest {

    /** The JUnit tag on every test that uses the shared dev database. */
    String TAG = "shared-dev-db";
}
