package com.ws;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

// Intent pinned off: a shell that exports WS_INTENT_ENABLED=true would otherwise start this context with intent on,
// and its startup would mark a running gateway's in-flight approved runs as interrupted in the shared database.
@SpringBootTest(properties = "ws.gateway.intent.enabled=false")
class AzureAdWsIntegrationAzureApplicationTests {

	@Test
	void contextLoads() {
	}

}
