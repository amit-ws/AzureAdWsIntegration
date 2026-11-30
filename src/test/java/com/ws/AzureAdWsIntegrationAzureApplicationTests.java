package com.ws;

import org.junit.jupiter.api.Test;

// The full application context, kept away from a running gateway's live state in the shared dev database
// (intent off, no MCP client start-up or shutdown, no session sweeps, no scheduled key rotation).
@SharedDevDatabaseTest
class AzureAdWsIntegrationAzureApplicationTests {

	@Test
	void contextLoads() {
	}

}
