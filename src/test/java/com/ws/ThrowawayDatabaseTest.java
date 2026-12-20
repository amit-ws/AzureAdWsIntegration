package com.ws;

import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.GatewayShutdownHook;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpClientInitializer;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRotationService;
import com.ws.wsAgenticSecurityGateway.support.ThrowawayPostgres;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.extension.ConditionEvaluationResult;
import org.junit.jupiter.api.extension.ExecutionCondition;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.boot.test.util.TestPropertyValues;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.test.context.ContextConfiguration;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * A full Spring test context on a PostgreSQL server of the test run's own ({@link ThrowawayPostgres}), starting from an
 * empty database, so the gateway creates every table itself, as on a fresh install. Use it for what only a real
 * database proves and the shared dev database can't: startup on a fresh schema, or changes to the schema itself. The
 * same parts are kept quiet as in {@link SharedDevDatabaseTest}.
 * <p>
 * Tagged {@value #TAG}. When no PostgreSQL programs are found, the tests are skipped with the reason; point at them
 * with {@code -Dws.test.pg-bin=/path/to/bin}.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Tag(ThrowawayDatabaseTest.TAG)
@ExtendWith(ThrowawayDatabaseTest.Available.class)
@SpringBootTest(properties = {
        "ws.gateway.intent.enabled=false",
        "ws.gateway.intent.background-jobs=false",
        "ws.gateway.intent.setup.model.enabled=false",
        "ws.gateway.intent.setup.enabled=false",
        "ws.gateway.intent.mode-seed-writes=false",
        "ws.gateway.session.cleanup-on-startup=false",
        "ws.gateway.session.reaper-enabled=false"})
@ContextConfiguration(initializers = ThrowawayDatabaseTest.Database.class)
@MockBean({McpClientInitializer.class, GatewayShutdownHook.class, StsRotationService.class})
public @interface ThrowawayDatabaseTest {

    /** The JUnit tag on every test that uses a throwaway database. */
    String TAG = "throwaway-db";

    /** Skips the test, with the reason, when there's no PostgreSQL to start. */
    class Available implements ExecutionCondition {
        @Override
        public ConditionEvaluationResult evaluateExecutionCondition(ExtensionContext context) {
            return ThrowawayPostgres.binaries()
                    .map(bin -> ConditionEvaluationResult.enabled("PostgreSQL programs in " + bin))
                    .orElse(ConditionEvaluationResult.disabled(
                            "PostgreSQL binaries not found; set -Dws.test.pg-bin"));
        }
    }

    /** Points the context at the throwaway server, starting it on first use. */
    class Database implements ApplicationContextInitializer<ConfigurableApplicationContext> {
        @Override
        public void initialize(ConfigurableApplicationContext context) {
            ThrowawayPostgres pg = ThrowawayPostgres.shared();
            TestPropertyValues.of(
                    "spring.datasource.url=" + pg.jdbcUrl("ws_agentic_security"),
                    "spring.datasource.username=" + ThrowawayPostgres.USER,
                    "spring.datasource.password=",
                    // A root key of the run's own, as the database is (build order step 55).
                    "ws.gateway.keys.root=" + TestRootKey.reference()).applyTo(context.getEnvironment());
        }
    }
}
