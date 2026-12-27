# M2 design, amended: keep what servers and agents declare, and pin every capability

**Status.** Saved in the gateway repository on 2026-12-14 as the one M2 design (build-order Step 25); the earlier draft is retired. Stage 1 is built. Section 11's plan corrections are applied to intent-engine-plan.md.

**This copy.** The final design with the checker's 24 findings resolved (errors E1-E12, omissions O1-O12). Each changed point carries its finding's tag. A change that a fix forced elsewhere, for consistency, carries a NEW-n tag. No other decision changed. Section 12 is new: the two items left to the owner.

**Second pass.** Independent verifiers then raised 26 problems, each checked against the code (V1-V26, table below). The changes carry their V tag; NEW-7 onward mark consistency changes this pass forced. One problem (V20) is the same as V2 and is resolved with it.

**Base.** Judge 1's recommendation, design B, trimmed. It takes A's regression-safe mechanics:
- setter injection only for the optional piece;
- the McpAdapter and HopOrchestrator constructors stay untouched;
- the finance test net stays untouched.

It also takes C's downstream hooks:
- change events that M4 drafts from;
- the endpoint fingerprint that M3 keys on;
- a result table per pin that M5 reads.

Every error the judges found is fixed, and each is named as "Rejected" where it applies. Where the judges disagreed, I re-checked the code (javap on mcp-0.12.1, networknt 1.5.7, a2a-java-sdk-spec 1.0.0.Final, spring-tx 6.1.13 and spring-boot-test 3.3.4, plus the anchors cited below).

**Paths.**
- G = the gateway repository, AzureAdWsIntegration, branch ai-summit-intentAuthZ.
- J = G/src/main/java/com/ws/wsAgenticSecurityGateway.
- T = G/src/test/java/com/ws/wsAgenticSecurityGateway.
- R = G/src/main/resources.
- AG = the agents repository, a2a-sample-agents, branch main.

**Line anchors (re-checked 2026-12-14, Decision 34).** The numbers were taken from the 2026-12-13 evening working trees, two hours before M1's last commits (gateway 19aea9a, agents 20cd295). They were re-checked against gateway da7fdab with M2 Stage 1, agents 20cd295 and console 7bad51b. An anchor in a file nobody has touched since stands as written. In the 13 cited files that changed (12 in the gateway and agents, plus the console's llm.js), every anchor was found again by the code it names: 27 moved and are updated here, and the rest still point at the same lines. Where a sentence records an earlier position on purpose (the first draft's anchors, E8), it is kept and the current one follows. Each stage re-reads its anchors when it is built.

**Where each finding landed.**

| Finding | Where |
|---|---|
| E1 a restart-safe stale-listing guard | Decision 26; 5.5; Stages 3 and 4 done-when |
| E2 removals applied after commit really commit | Decisions 8, 26; section 6; Stage 3 database test; risk 4 |
| E3 a pin problem can't stop the registry events; the notice path's endpoint | Decisions 8, 22; 5.4, 5.5; section 6; Stages 1 and 2 |
| E4 stored results vs "never stored" | Decisions 12, 29, 37; contradiction 11; Stage 2 |
| E5 gate-on tests only on throwaway databases | Decision 10; Stages 3, 4 and 7 |
| E6 the redirect rule | Decision 16; 5.7; Stage 4 |
| E7 templates when resources aren't offered | Decision 6; section 4; 5.4; Stages 2 and 3 |
| E8 how the sample agents read results | Decisions 36, 38; Stage 5; risk 11 |
| E9 what Stage 7 can count | Decision 33; Stages 7 and 8 |
| E10 the skill-access wording | Decision 8; Stage 4; section 11 |
| E11 a tool's name sent as a skill | Decision 23; Stage 8; section 11 |
| E12 plan :163 and :1306 | Decision 1; section 11 |
| O1 ApprovedRunTest | Stage 6; section 8 |
| O2 an imported card after a restart; the import signature; the cap | Decision 16; 5.7; Stage 4; section 8; risk 19 |
| O3 readers whose numbers move | section 8 |
| O4 an A2A library upgrade re-pins every card | risk 18; section 11 |
| O5 M4's "can't be verified" outcome | section 10; section 11 (:401, :407) |
| O6 file parts | Decision 13; 5.10; Stage 8; risk 20 |
| O7 plan tests without a stage test | Stages 1 and 6 |
| O8 the open items | section 12; section 11 |
| O9 McpSession.java in the Files list | section 11 |
| O10 moved anchors | this header; Decisions 9, 12, 34; contradictions 9, 10; Stage 6 |
| O11 LabelCoverageReport | Decision 8; section 8 |
| O12 an MCP server and an agent with the same name | Decision 9; risk 21 |
| NEW-1 known credentials kept out of records and logs | Decision 37; 5.11; Stage 2 |
| NEW-2 items that couldn't be fingerprinted keep their rows | Decision 8; 5.4, 5.5 |
| NEW-3 the agents' commit lands before whole results | Decisions 33, 36; section 7 numbering; section 8 |
| NEW-4 the classifier reads the masked text, live and on reprocess | Decision 12; Stage 2 |
| NEW-5 one owner at a time in the writer | Decision 26; 5.5 |
| NEW-6 one list of secret names | Decision 37; Stage 2 |

**Second pass: where each verifier finding landed.**

| Finding | Where |
|---|---|
| V1 a registry-event listener's failure after commit never changes the admin's answer | Decision 8; section 6; Stage 4; section 11 |
| V2 (and V20) the doors stay silent only when no agent shares a tool server's name | Decisions 8, 9; contradiction 8; section 6; risks 6, 21; Stage 4; section 11 |
| V3 a removal can still be lost; M4's nightly check closes it | 5.5; risk 4; section 10; section 11 (:401) |
| V4 NOT_OFFERED and NOT_RUN when an earlier kind throws | Decision 6; 5.4; Stage 2; section 11 |
| V5 how Spring runs after-commit listeners | Decisions 8, 26; section 6 |
| V6 registerServer's rethrow citation | section 6 |
| V7 (O3) the post-processor's own readers, and the drift alert | section 8; Stages 2, 6, 8; section 11 |
| V8 (E8) one error prefix for the gateway's refusals and a tool's own errors | Decision 38; Stages 5, 6; section 11 |
| V9 (E8) the sample agents read what the egress check reads | Decision 38; Stage 5; risk 11; section 11 |
| V10 the sample agents stop writing result text to their logs | Decision 38; Stage 5; sections 8, 10, 11; risk 15 |
| V11 the stored copies in the agents repository | section 12; section 11 |
| V12 every text field of a record is masked before it is cut to fit | Decision 37; section 6; Stage 2; section 11 |
| V13 the startup log line that prints a stored address | Decisions 29, 37; section 6; Stage 2; section 11 |
| V14 the new detector in the built-in detector list | Decision 37; Stage 2; section 11 |
| V15 a serverInfo.version change has a test | Stages 1, 3; section 11 |
| V16 the withheld-file sentence when the size isn't known | Decision 13; 5.10; Stage 8; section 11 |
| V17 (E6) the redirect rule's wording and basis | Decision 16; Stage 4; section 11 |
| V18 (E10) grant edits already recompute | Decision 8; Stage 4; section 11 |
| V19 (E11) registered agents are refused before the lookup | Decision 23; Stage 8; section 11 |
| V21 the redirect rule tested as a pure function | Decision 16; Stage 4 |
| V22 a failed startup fetch writes its sync row | Decision 16; 5.4, 5.7; section 6; Stage 4; section 11 |
| V23 the refusal sentences | Decision 16; 5.7; Stage 4; section 11 |
| V24 AgentSourceReconcilerTest's anchors | Stage 4; section 8 |
| V25 (O4) risk 18 rests on the exact pin | risk 18; section 11 |
| V26 section 11's What people see | section 11 |
| NEW-7 second-pass anchors | header; Decisions 9, 12, 29, 34, 37, 38; contradiction 10; section 6; risk 11; Stages 2, 5, 6; section 11 |
| NEW-8 test_mode_hooks.py's golden log comparison changes on purpose (forced by V10) | Stage 5; section 8 |
| NEW-9 the same-name clash's visible effect (forced by V2) | Decision 8 (rejected premise); contradiction 8; Stage 4; section 8; risk 21; section 11 |
| NEW-10 the new detector can be tuned like every built-in one (forced by V14) | Decision 12 |
| NEW-11 Stage 5's attack turn in the Alpha Vantage budget and the regression bar (forced by V8) | Decision 33; Stage 5; section 8 |
| NEW-12 M4's plan text carries the nightly removal check (forced by V3) | section 11 (:401) |
| NEW-13 section 11 re-read against the stages: its file list names the existing gateway tests changed on purpose (section 8's table), and its done-when names Stage 4's stopped-agent check | section 11 |

## 1. Decisions

Points 1-19 follow the critic's must_settle list in its own numbering. Further decisions start at 20. Decisions 37 and 38 are new in this copy.

**1. What a pin is computed from, per protocol.**
- **MCP.** An explicit projection of the MCP Java SDK 0.12.1 records the gateway already parses: Tool, Prompt, Resource, ResourceTemplate, plus the server's Implementation and instructions.
- **A2A.** A projection of the raw card JSON: the body as fetched, or an imported card exactly as posted, copied before the import fills in defaults.
- **Format tags.** Every pin carries one: mcp.tool/1, mcp.prompt/1, mcp.resource/1, mcp.resource-template/1, mcp.server/1, a2a.skill/1, a2a.card/1. A tag never names a library version.
- **Plan wording (E12).** Plan :163, :243, :370, :750, :900, :1211 and :1306 get one wording: "the definition as the gateway reads it" (section 11).
- **Basis.**
  - javap of mcp-0.12.1.jar: Tool has (name, title, description, inputSchema, outputSchema, annotations, meta), and JsonSchema keeps six keys. So the records are exactly what the gateway can see and pass on.
  - A2A 1.0 §8.4 signs the card's own JSON.
  - The SDK drops v0.3 `security`.
  - Import fills defaults and then parses with Gson (A2aAdminController.java:111-112), while fetch parses through the resolver.
  - So M4 needs the card as declared. Trail of Bits mcp-context-protector likewise hashes the parsed, normalised definition.
- **Rejected.**
  - A raw tools/list capture. HttpMcpTransport.java:241-243 converts to records before any hook, so a second parser would be a second source of truth.
  - SDK-record pins for A2A.
  - A's tag naming the SDK version: every library bump would re-pin everything with no upstream change.

**2. Canonical form.**
- **One class.** An in-house RFC 8785 (JCS) class, J/capabilityRegistry/pin/Rfc8785.java. M4 reuses it for card signatures.
- **pin** = the house s256 (base64url SHA-256 with no padding, 43 characters; the CanonicalJson.java:47-53 form) of the RFC 8785 bytes of {"definition": D, "format": F}.
- **definition_text** = the RFC 8785 text of D.
- **upstream_key_s256** = s256 of the key's UTF-8 bytes.
- **Basis.**
  - RFC 8785 §3.2: keys sorted by UTF-16 code units, ECMAScript number form, minimal escapes.
  - A2A 1.0 §8.4 signs the RFC 8785 form (plan :756).
  - Double.toString gives the shortest round-trip digits on JDK 19+ (JDK-4511638), and the runtime is JDK 21.
- **Rejected.**
  - CanonicalJson with a cj1 tag. It keeps nulls and Jackson's number forms (CanonicalJson.java:17-18), so it is not RFC 8785, and M4 would need a second form.
  - The erdtman json-canonicalization library: a new dependency, so a download.
  - Jackson's sorted writer: it writes 1.0E21 and uppercase escapes, and ORDER_MAP_ENTRIES_BY_KEYS doesn't sort JsonNode trees.

**3. Fields per kind and the one empty rule.**
- **The rule (both protocols).**
  - At the members a format names, a value that is null, absent, "" or [] is left out.
  - An object is kept whenever present, even {}.
  - Everything below a named member is kept exactly as parsed: nulls, false, 0 and array sequence included.
  - Object keys are sorted only by RFC 8785. No array is re-sequenced.
  - So for A2A, null, absent and [] count the same at the named members.
- **Fields per kind** are in section 5.3.
- **Never hashed:**
  - _meta (also never stored);
  - the gateway's owner names and published names;
  - the tenant;
  - the endpoint;
  - the card's version;
  - signatures (version and a signature summary are recorded beside the pin).
- **Basis.**
  - OWASP MCP Security Cheat Sheet: pin the complete tool definition. The OWASP agentic top 10 names unpinned hints as a gap.
  - MCP ToolAnnotations give an absent hint a default that differs from false (destructiveHint defaults to true, openWorldHint to true), so false and absent must differ.
  - An outputSchema of {} is not "no outputSchema" for the SDK's structured-output wrapper, so {} is kept.
  - Chrome re-asks only when permissions change (plan :189), so version labels stay out of the pin.
- **Rejected.**
  - B's separate empty rule per protocol.
  - C dropping {} at members and sorting required and tags.
  - Hashing only the description (mcp-scan v0.4.2 used an MD5 of the description).

**4. Kept history, not extra digests.**
- An append-only definition history keeps every distinct definition text per row.
- The change events record the from and to pins and the names of the top-level members that differ (neutral member names, no wording tags).
- M5 defines "a wording-only change" over the stored texts.
- **Basis.** mcpproxy-go and Trail of Bits keep the previous and the current text in order to show a diff. Plan :902 gives M5 the wording rule.
- **Rejected.** B's and C's wording and contract digests. They would freeze M5's rule into M2's format, and B and C already disagree on what counts as wording.

**5. Key, published name, tenant, ACTIVE.**
- **Unique key** uk_intent_capability_snapshot_key on (ws_tenant_name, protocol, owner_name, kind, upstream_key_s256). The upstream key is also kept as text.
- **published_name** is a plain column with no foreign key.
- **Owner rows** (SERVER, CARD) use the fixed keys "server" and "card".
- **Tenant.** Always explicit: from the MCP session, the agent's directory row or the admin request thread. The worker never falls back to TenantContext.
- **ACTIVE** means "present in the owner's last completed listing of that kind", not "callable now".
- **Basis.**
  - Registry ids churn: every sync deletes and re-inserts the rows (McpCapabilityRegistrar.java:157-162).
  - Labels must survive a server rename by pin (plan :386).
  - A resource URI can exceed a btree key, so the key uses its digest.
- **Rejected.**
  - Keying by published name (FE-S4).
  - Foreign keys to mcp_* rows.
  - A "callable now" status, which would flip on every disconnect.

**6. Completed sync.**
- **The one try stays.** fetchAndCacheTools keeps today's single try for tools, then resources, then prompts, with the same audits (McpSessionManager.java:273-330). It now also returns the outcome per kind. The try ends at the first call that throws, a "not supported" answer included (one catch, :326-329), so the advertised kinds after it are NOT_RUN; a kind the server doesn't advertise is NOT_OFFERED whatever happened to the others (5.4, V4).
- **Templates (E7)** are listed in their own try after it, under the resources capability they belong to:
  - resources not advertised after a successful initialize: templates are a completed empty listing too (NOT_OFFERED, no call), so their rows go GONE with the resources' rows;
  - resources advertised, and the main try got to resources (COMPLETED, or NOT_OFFERED because the server answered "not supported"): templates are listed, and their own outcome is COMPLETED, NOT_OFFERED or FAILED;
  - RESOURCE FAILED or NOT_RUN: templates are NOT_RUN, so their rows are untouched.
- **"Not supported" answers.** -32601 or "does not provide" counts as NOT_OFFERED (McpErrors, moved from McpClientService.java:196-209).
- **A kind not advertised** after a successful initialize is a completed empty listing, so its rows go GONE.
- **Null capabilities** means no kind completed.
- **GONE only for completed kinds.**
- **The fail-closed wipe stays.** A fresh session that fails to list still registers nothing, as today.
- **Basis.**
  - MCP lifecycle: a server that offers a kind must declare it.
  - MCP 2025-06-18, server resources: resources/templates/list belongs to the resources capability, so a server that doesn't declare resources offers no templates (E7).
  - The registry already drops an unadvertised kind on reconnect, because the fresh session lists nothing (McpSessionManager.java:119-155). So pins mirror what agents can reach.
- **Rejected.**
  - The critic's and B's "a kind no longer advertised changes nothing". It would leave rows ACTIVE that agents can no longer reach.
  - Templates NOT_RUN when resources aren't advertised: their rows would stay ACTIVE for ever with nothing able to reach them (E7).
  - B's failing the connect.
  - C's separate try per kind, which changes today's behaviour.

**7. Admin removal.**
- **Where REMOVED comes from.** A CapabilityOwnerRemovedEvent is published by:
  - ServerConfigService.deleteServerConfig, right after configRepository.delete (ServerConfigService.java:175, method :160-179);
  - A2aAgentIngestionService.remove (:97-103).

  It is applied after commit.
- **What never marks anything:**
  - McpCapabilityRegistrar.removeServer (reached from every disconnect, McpSessionManager.java:485);
  - SERVER_DISCONNECTED (:486);
  - update, disable or reconnect;
  - a failed fetch;
  - the agent detail and health reads;
  - DELETE /api/mcp/servers and /api/mcp/servers/{name} (McpClientController.java:115-137). These only disconnect (McpClientService.java:318-321).
- **Return after removal.** A REMOVED owner that is listed again comes back RETURNED, with first_seen kept.
- **Basis.** Delete reaches the registrar only through the same removeServer that every disconnect and reconnect uses (ServerConfigService.java:168 → McpSessionManager.java:485), so removal cannot be read there.
- **Rejected.** Marking at removeServer, which would flap on every admin reconnect or config edit.

**8. Writer hook.**
- **Neutral events** live in J/capabilityRegistry/event: CapabilitySyncEvent, CapabilityOwnerRemovedEvent, CapabilitySnapshotChangedEvent and the ListingSequence counter (Decision 26).
- **Protocol code** builds the declared items with the pin projections, one item at a time (E3). An item that can't be put in standard form (a lone surrogate, NaN, or a number past the double range, section 5.1) is skipped with the note "A declaration couldn't be put in standard form, so it wasn't fingerprinted.", and its key travels in the event as skipped, so its row is left exactly as it is (NEW-2). Protocol code never imports intent, so the neutrality ratchet's scope doesn't grow.
- **MCP publishes after the registry event (E3).** The sync event is built and published in its own try, after the registry try (McpSessionManager.java:133-161 at connect, :342-376 on a notice), and only when registerServer returned. So a pin problem can never stop SERVER_CONNECTED or SOUTHBOUND_TOOLS_CHANGED, and the doors and the filter cache always learn the server's tools.
- **CapabilityPinner** (J/intent/setup) is a @TransactionalEventListener(AFTER_COMMIT, fallbackExecution=true). It:
  - checks the setup gate;
  - enqueues on the capabilityPinExecutor bean (one thread, queue 1000, AbortPolicy), declared in J/intent/setup/SetupExecutors.java beside the auditExecutor precedent (J/audit/config/AuditAsyncConfig.java:19);
  - when the queue is full, drops sync events with a WARN (rate-limited), and the next full listing heals the state;
  - applies removal events on the publishing thread when the queue is full;
  - runs each event in its own TransactionTemplate with PROPAGATION_REQUIRES_NEW and a 10 s timeout (E2). On the publishing thread, after the admin's transaction committed, that is what makes the removal commit;
  - catches every exception and never throws (E3). With no transaction (startup connects, ServerConfigService.reconnectServer :193-211, the re-list path) fallbackExecution runs it on the publishing thread, where an exception would reach the publisher's own try around the publish (E3); after a commit Spring runs it in afterCompletion and only logs an exception (TransactionSynchronizationUtils.invokeAfterCompletion, spring-tx 6.1.13, javap) (V5);
  - carries no @Transactional on the listener method itself.
- **The pinner never listens to CapabilityRegistryChangedEvent.**
- **A2A is best-effort.** A pin problem is logged and never changes or fails a registration. The A2A sync event is published in its own try too.
- **The registry event for A2A.** A2A admin add, import and remove now also publish CapabilityRegistryChangedEvent (reasons A2A_AGENT_ADDED, A2A_AGENT_IMPORTED, A2A_AGENT_REMOVED), after commit. Startup activation doesn't: warmCache runs after the reconcile, @Order(100) after @Order(10), AgentCapabilityFilterService.java:49-55. Two listeners act on it (O11):
  - the filter cache (AgentCapabilityFilterService.java:65-71, @Order(100)) recomputes every agent's allowed capabilities;
  - LabelCoverageReport (J/intent/service/LabelCoverageReport.java:85-91, @Order(200)) recomputes the coverage report and logs only when its result changed, so an A2A add, import or remove can now add a coverage log line.

  Both only read; a failure in either is logged and never changes the admin's answer (V1). The doors' listeners diff MCP kinds only, so they stay silent unless the agent's name is also a tool server's name (risk 21) or the doors were already behind the registry, for example after registerServer wrote memory (McpCapabilityRegistrar.java:266) and then threw (:275-280), so SERVER_CONNECTED never went out (V2).
- **The AfterCommit helper (V1)** publishes the event from afterCommit() inside a try/catch that logs one WARN and never rethrows; with no transaction it publishes at once inside the same catch. So a listener's failure never changes the admin's answer for a change that committed, and the next registry change refreshes the cache. No multicaster error handler is configured, so a failing listener also skips the ones after it for that event, as a tool server's event does today (McpSessionManager.java:157-158); all of them run again on the next registry change.
- **Basis.**
  - The filter cache reloads every agent only on that event (AgentCapabilityFilterService.java:65-85). A grant edit recomputes the agents it touches against the live registry (CapabilityProfileService.java:125, :154, :183, :200 → AgentCapabilityFilterService.java:123-152, reading :183). The event comes today only from a tool server's connect, notice or disconnect (McpSessionManager.java:157, :371, :486). So adding, importing or removing an agent updates agents' skill access at once (before, grants that already named an added agent waited until a restart, a tool-server reconnect or an edit to those grants). Calls to a removed agent's skills already failed at once, at the lookup (HopOrchestrator.java:1613-1624) (E10, V18).
  - The doors diff only tools, prompts and resources and notify only on a real difference (HttpMcpServerInitializer.java:265-373).
  - Spring Framework 6.1, the TransactionSynchronization.afterCompletion and afterCommit javadocs (spring-tx 6.1.13 runs AFTER_COMMIT listeners in afterCompletion, TransactionalApplicationListenerSynchronization, javap) (V5): after commit the transaction's resources are still bound, data access there still "participates" in the original transaction with no commit following, so an operation called from there must use PROPAGATION_REQUIRES_NEW. RestrictedTransactionalEventListenerFactory (spring-tx 6.1.13, javap) refuses @Transactional on such a listener unless it is REQUIRES_NEW or NOT_SUPPORTED (E2).
  - Spring's TransactionSynchronizationUtils.invokeAfterCommit has no handler, and AbstractPlatformTransactionManager.processCommit passes its exception to the @Transactional caller after the commit (spring-tx 6.1.13, javap). Without the helper's catch, a listener failure would answer the admin with an error (A2aAdminController.java:74-76, :120-125, :229-234) for a change that was made (V1).
- **Rejected.**
  - A's synchronous write inside the synchronized connect.
  - C's caller-runs executor, which breaks per-owner sequencing.
  - A's premise that the A2A event would broadcast (it does only in the same-name case, risk 21; NEW-9).
  - The default PROPAGATION_REQUIRED: a removal applied after commit would join the committed transaction and never commit (E2).
  - Publishing the sync event inside the registry try: a projection error would swallow the registry event (E3).

**9. Tenant on the A2A path.**
- **Discovery.** DiscoveredAgent (DiscoveredAgent.java:12) gains tenant and agentId. SelfDescribeAgentSource fills them from the agent row (:37-39). AgentSourceReconciler passes them to activate (:64).
- **Admin paths** read TenantContext on the request thread and carry it explicitly in the event.
- **A blank tenant** writes nothing and logs once per owner.
- **The same agent name in two tenants** gets separate rows. The registry stays global, as today, and the sync records the clash with a fixed note.
- **Pre-existing; M2 makes its effect immediate (O12, V2; risk 21).** An MCP server and an A2A agent with the same name evict each other's registry entries: registerServerCapabilities evicts by owner name in one index both protocols share (CapabilityRegistryService.java:42-52; A2aCapabilityRegistrar.deregister :58-61). Pins are keyed by protocol, so their rows stay apart, but the registry serves only the last one registered. M2 doesn't change the eviction, but its A2A registry event (Decision 8) makes the doors and the filter cache act on it at once, where before they acted at the tool server's next event. Named in risk 21; clashing names are not refused.
- **Basis.**
  - Every intent table is per tenant (RunStore conventions).
  - Test boots write 'system'-tenant audit rows today (GatewayAuditService.java:2737-2745, NEW-7), which a fallback tenant would copy.
- **Rejected.** B's refusing a name across tenants; a 'system' fallback tenant.

**10. The setting.**
- **Name:** ws.gateway.intent.setup.enabled (env WS_INTENT_SETUP_ENABLED, default true).
- **Where it lives:**
  - a nested Setup group in IntentProperties (beside Capture, J/intent/IntentProperties.java:112-150);
  - the yml block after R/application.yml:171, with a plain comment.
- **Gate** = setup.enabled && background-jobs (the IntentModeService.java:150 precedent, J/intent/mode).
- **Test annotations.** Both set it to false explicitly: SharedDevDatabaseTest.java:37-41 and ThrowawayDatabaseTest.java:39-44. Both already set background-jobs=false.
- **Proof:**
  - a reflection test reads both annotations' properties;
  - a never() test per writer;
  - every database test that writes setup rows uses @ThrowawayDatabaseTest with @TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true"}). The gate needs both, so one flag alone leaves it off (E5).
- **@TestPropertySource wins** over the annotation's own values: spring-boot-test 3.3.4's SpringBootTestContextBootstrapper puts the @SpringBootTest properties first (javap), so the test's later values take precedence.
- **Never under @SharedDevDatabaseTest (E5).** Background jobs there would mark the live gateway's in-flight approved runs as interrupted and run the sweeps against the shared database (application.yml:161; HoldService.java:178, :1043; TaskStateRegistry.java:73). On a throwaway database they touch only test rows, and mode-seed-writes stays false in the annotation.
- **Own tenant per test.** Every test class on the throwaway server shares it (ThrowawayPostgres), and a gate-on boot's startup reconcile may write rows. So each such test uses its own tenant name and asserts only that tenant's rows.
- **Basis.** One switch for every setup writer (plan :370), tied to background jobs as for seed writes.
- **Rejected.**
  - A separate SetupProperties class (plan :372).
  - C's independent switch.
  - Proving it by row counts, which can't separate a fast boot from a gated one.
  - Turning the gate on under the shared dev database (E5).

**11. Result path.**
- **What agents receive.** ToolCallOrchestrator.java:42-45 sends:
  - every content block;
  - structuredContent;
  - the tool's own isError (the result's downstreamFailed).

  It does so on all three doors, which call it (HttpMcpServerInitializer.java:228, StatelessMcpServerInitializer.java:294, StdioMcpServerInitializer.java:206).
- **_meta.** Upstream _meta is not passed on, as today; M15 owns result _meta. The gateway sets one key of its own, io.whiteswansec/toolError: true, only on a result the tool itself flagged as an error, so the console can tell a tool's failure from the gateway's refusal (built in Step 30). When M15 starts passing upstream _meta on, it must drop that key from what the tool sent, or a tool could make its answer look like a failure the gateway let through.
- **Null content.** It becomes [] (McpClientService.java:239-245 throws a null-pointer error today).
- **No outputSchema reaches agents before M5.** So the library adds no result wrapper: McpAsyncServer wraps a tool's call handler in StructuredOutputCallToolHandler only when the listed tool's outputSchema is non-null (javap, mcp-0.12.1), and that wrapper turns a text-only result into an error. A tool that declares an outputSchema upstream but returns only text reaches agents as text (O7, tested in Stage 6).
- **Checks are record-only.** Results are checked against the declared outputSchema and recorded per pin in a table that never resets (Decision 20). A mismatch never changes a result.
- **The checker.**
  - A subclass of the SDK's DefaultJsonSchemaValidator that keys its cache by the schema's RFC 8785 digest. It overrides the protected generateCacheKey, which otherwise uses $id or Map.hashCode().
  - The cache is cleared past 256 entries (public getCacheSize/clearCache).
  - A keyword guard comes first (section 5.9).
  - It runs on its own bounded executor, the resultCheckExecutor bean (1 thread, queue 500; when full, a result is skipped with a rate-limited WARN), never on the audit executor. Its upserts run in REQUIRES_NEW transactions (Decision 26).
- **Trigger.** A setter-injected neutral ToolResultObserver on McpClientService (no-op by default, never throws). So governed, approved and direct calls are all covered.
- **The audit record.**
  - A tool's own error is recorded as status FAILURE, severity WARN, message "The tool reported an error.".
  - The orchestration record stays SUCCESS.
  - Every record is masked before it is stored (Decision 37).
- **The approved path.** callApprovedTool returns ok+downstreamFailed (not error), and HopOrchestrator.java:1457 becomes `ok = result != null && !result.error() && !result.downstreamFailed()`. The run still ends FAILED/TOOL_ERROR, and its error text is now classified like every other result.
- **The sample agents** read the new fields as Decision 38 says, from the stage before (NEW-3).
- **Basis.**
  - MCP 2025-06-18 tools: isError and structuredContent are the tool's own result.
  - OpenTelemetry MCP conventions record a tool error as an error.
  - The read-out and step words already have the wording ("sent, the tool reported a failure", readout.py:667-683; StepWords.java:105-114).
- **Rejected.**
  - A's SUCCESS plus a flag.
  - Failing calls on a mismatch.
  - B's and C's _meta passthrough (unscanned).
  - C's sink on the normal path only.
  - C's uncontained validator.

**12. One egress text for live and reprocess.**
- **One function** over JSON, McpResultText (J/protocol/mcp/result). It joins:
  - text blocks;
  - embedded text resources;
  - resource_link name and uri;
  - the structured part as RFC 8785 text, only when no text block carries it.
- **"Carries it"** means a text block that parses to the same canonical JSON, or a single-member object whose string value equals a text block (the generic wrapper).
- **Skipped:** images, audio and blobs.
- **The record payload** stays {"content":[...]}, plus "structuredContent" only when not carried, plus "isError": true only when true.
- **No new credential copies (E4).** Storing the uncarried structured part lands in Stage 6, after Stage 2 masks every record before it is stored (Decision 37). So the record can't copy a configured credential again, for example a rate-limit reply that repeats the key in its structured part.
- **Reprocess.** PostProcessorReprocessService.rawResponseFor (:169-186, which today classifies payload.toString()) uses RecordText:
  - tool records go through McpResultText;
  - resource records give their text contents;
  - the orchestration marker for skills and prompts gives its stored content string, which is already the live text (GatewayAuditService.java:987-993, NEW-7).
- **The classifier reads the masked text, live and on reprocess (NEW-4).** EgressClassificationService.classifyAsync and the reprocess path both run the text through KnownSecrets.mask before classifying and measuring. The marker is a SECRET finding through a new built-in recognizer, so live and reprocessed findings stay equal, and a configured credential reaching an agent is reported. Like every built-in detector, an admin can turn it off or re-map it on the Rules page (V14, NEW-10); the masking of records and logs doesn't depend on it. What agents receive is not masked (Decision 37).
- **Basis.**
  - The live classifier reads fullText while reprocess reads the record's JSON text, so reprocessed findings differ from live ones today.
  - Records are masked from Stage 2 (Decision 37). An unmasked live text would differ from its own record wherever a known value appears, so the one-text rule needs the same mask on both.
  - Data-loss-prevention practice records the kind of data found, not the value.
- **Rejected.** Always appending the structured part (double-counts volume); A parking this on M15; classifying the unmasked live text (live and reprocess would differ again).

**13. Another agent's reply.**
- **Dialect.** The door keeps its dialect.
- **A new A2aReply parser:**
  - unwraps the 1.0 {"task"} and {"message"} results;
  - reads 0.3 parts (kind text, data, file) and 1.0 parts;
  - normalises the state: lowercase, strip task_state_, remove '-', '_' and spaces.
- **State mapping:**
  - a Message, or no state → COMPLETED;
  - completed, failed, rejected, canceled or cancelled → the same state;
  - input-required, auth-required, submitted, working, unknown or unrecognised → FAILED, with a plain sentence first and then the other agent's parts.
- **What goes into the reply:**
  - the status message's parts go first;
  - the other agent's artifacts become Task.artifacts;
  - metadata is dropped and not classified;
  - files follow the file rule below.
- **Files (O6).**
  - A file by reference (uri) is forwarded as a reference and never fetched; its egress text is its name and uri.
  - A file with inline bytes is forwarded only when the decoded bytes are at most 1 MiB, the reply's inline files stay within 4 MiB, and the bytes are text: strict UTF-8 with no NUL character, whatever type the file declares. Its decoded text joins the egress text.
  - Any other inline file is withheld. In its place the reply carries the text part "The other agent sent a file that couldn't be checked, so it wasn't passed on: {name}, {size} bytes." (the name cut at 256 characters; with no name, "...passed on: {size} bytes.").
  - **{size} (V16)** is the decoded length. When the encoded text is longer than 1 MiB of data needs, the size is computed from its length (3 bytes per 4 characters, less padding) without decoding, and the file is withheld. Inline data that isn't valid base64 can't be measured, so its sentence leaves the size out: "The other agent sent a file that couldn't be checked, so it wasn't passed on: {name}.", or with no name "The other agent sent a file that couldn't be checked, so it wasn't passed on.".
- **Single-text replies** stay byte-identical, proven by a golden fixture with ids and time blanked.
- **endedBadly** = any state except completed. Step words are unchanged.
- **Sentences:**
  - "The other agent needs more information and did not finish."
  - "The other agent needs a sign-in and did not finish."
  - "The other agent had not finished when it replied."
  - "The other agent ended in a state that can't be passed on."
- **Sentences when no text came back:**
  - "The other agent reported that the task failed."
  - "The other agent declined the task."
  - "The task was canceled."
- **Basis.**
  - The door serves only message/send (A2aInboundController.java:144-147) and mints a fresh task id per reply (A2aMessageMapper.java:111), so it can't carry an interrupted task forward.
  - The advisor reads the first 600 characters (agent_brain.py:141-144), so the first text stays first.
  - OWASP File Upload Cheat Sheet: don't trust a file's declared type, check its content and cap its size. git treats a NUL in a file's first 8000 bytes as binary. The egress check reads text only, so content it can't read must not pass inline unchecked.
  - Today file parts never reach the caller (A2aMessageMapper.java:113 sends only the summary), so the rule closes a channel before M2 opens it.
- **Rejected.**
  - Passing input-required on (invites a follow-up the door can't route).
  - C leaving endedBadly unchanged.
  - Forwarding metadata.
  - Forwarding inline bytes of any type or size: a new channel the egress check can't read (O6).

**14. Upstream protocol version.**
- Stay on 2024-11-05.
- Store the agreed version from getCurrentInitializationResult().protocolVersion() at McpSessionManager.java:149 and :360. Today both pass null. It goes into mcp_server.protocol_version and the sync row.
- **Basis.**
  - The SDK default is McpTransport.protocolVersions() = [2024-11-05], and HttpMcpTransport doesn't override it.
  - HttpMcpTransport sends no MCP-Protocol-Version header (HttpMcpTransport.java:80-90), which the 2025-06-18 HTTP transport requires on every request.
  - The fields M2 pins are parsed whatever version is agreed: live Alpha Vantage sends annotations and outputSchema under 2024-11-05.
- **Rejected.** B's 2025-06-18 offer, which also landed before the null-content fix.

**15. Done-when, and TOOL_CALL.**
- **Done when:**
  - 137 tools, 2 server rows, 4 skills and 4 cards are ACTIVE, with pins and first_seen unchanged across two restarts and a reconnect;
  - every sync row written after each restart has applied=true (E1);
  - the agreed version is stored;
  - the broker's opt-in check tools (DEMO_TOOLS_OUTPUT_CHECK=1, default off, so the demo still lists 4) record one conforming, one wrong and one missing structured result;
  - Alpha Vantage results are counted, not used as proof (130 of 133 schemas accept any object);
  - the finance demo decides as before, the golden net is identical and the report card's verdicts are unchanged.
- **TOOL_CALL** is pinned like any tool, with no name-keyed proxy mark. M4's drafter flags dispatchers.
- **Basis.** Engine code carries no server or tool names. TOOL_CALL is unlabelled and ungranted today, so a mark would change nothing.
- **Rejected.** The plan's "Alpha Vantage results checked against their schemas" as proof; a proxy mark keyed on a tool name.

**16. Card fetch.**
- **AgentCardFetcher** on the JDK HttpClient:
  - connect timeout 5 s, total 10 s;
  - 256 KiB cap per card;
  - Redirect.NEVER, with up to 3 redirects followed by hand (E6). Each one must go to the same origin (scheme, host and port), or be the same host's move from http on port 80 to https on port 443. Any other target is refused: another host, another port, or https to http. After a move to https, later redirects must keep the https origin. The rule is one pure function, AgentCardFetcher.redirectAllowed(URI from, URI to), so it is tested over address pairs (V21);
  - the same URL as the resolver (base URL + /.well-known/agent-card.json);
  - parses exactly as the resolver does (JSONRPCUtils.parseJsonString, then ProtoUtils.FromProto.agentCard) and also returns the raw text.
- **Refusal words.** The admin who adds an agent sees the fetcher's message (A2aAdminController.java:57-77 returns it), so each is a plain sentence (V23):
  - "The agent's card address redirects to a different server or to an unencrypted address, which isn't allowed."
  - "The agent's card address redirects too many times."
  - "The agent's card is larger than 256 KiB."
  - "The agent's card didn't arrive in time."
  - "The agent's card address answered with status {code}."
  - "The agent's card couldn't be read."
- **Used by** activate, ingest and tryFetchCard. tryFetchCard never publishes.
- **Import (O2).**
  - A card is pinned as posted: each entry is copied before fillSpecDefaults (A2aAdminController.java:111).
  - The 256 KiB cap applies per card. Each entry of the posted body is measured on its own compact JSON, before defaults. An entry over the cap gets its own result line, "The agent's card is larger than 256 KiB." (the add path's sentence, V23), and the other entries go on. The whole body keeps today's handling (no limit, @RequestBody String at :86; risk 22).
  - ingestFromCard gains the posted card: `ingestFromCard(String agentName, String baseUrl, AgentCard card, PostedCard posted)`, with `PostedCard(ObjectNode asPosted, boolean namesRepeated)` nested in A2aAgentIngestionService beside IngestResult. Callers: A2aAdminController.java:113, and A2aAgentIngestionServiceTest :50, :64 and :74.
- **An imported agent after a restart (O2).**
  - The card an agent serves is what it declares: A2A discovery reads the card at the agent's well-known address.
  - At a restart every agent row that has an A2A base URL is re-activated, imported agents included: SelfDescribeAgentSource lists them (:30-39) and AgentSourceReconciler activates each (:64). An imported agent's base URL is its posted card's url (A2aAdminController.java:106-107). So the STARTUP sync pins the served card, and its pins replace the ADMIN_IMPORT pins.
  - When the posted card differed, the changes are recorded like any other. For example, a card posted without default modes, while the served card says text/plain, gives the CARD row a CHANGED event naming defaultInputModes and defaultOutputModes, and each SKILL row whose effective modes moved a CHANGED event naming inputModes and outputModes. first_seen is kept. Importing the posted card again flips them back, again as CHANGED.
  - A restart whose fetch fails completes nothing, so nothing goes GONE; only its STARTUP sync row is written, with the outcome FETCH_FAILED or UNREADABLE (section 6, V22). As today, that agent's skills aren't registered until its card can be fetched (activate :124-137).
- **v0.3 OpenAPI-style securitySchemes** are not normalised. The card stays unreadable as today, and the sync records "The agent's card couldn't be read.".
- **Duplicate member names.**
  - A fetched card's raw text is read with strict duplicate detection.
  - An import marks namesRepeated by a token walk over the posted body, entry by entry.
  - Duplicates skip pinning with a note, and registration goes on through the SDK parse as today.
- **Signatures.** The decoded protected headers (alg, kid, typ, jku) are recorded with status UNSIGNED, SIGNED_NOT_CHECKED or SIGNATURE_UNREADABLE. jku is never fetched.
- **Basis.**
  - A2ACardResolver has no timeouts and follows any redirect but https to http (Redirect.NORMAL, A2aAgentIngestionService.java:141).
  - Pins need the raw bytes.
  - OWASP SSRF Prevention Cheat Sheet: bounded size, and redirect-following turned off. That is the reason no redirect may leave the host the admin named; the few redirects kept are followed by hand, each one checked (V17).
  - RFC 6454: an origin is the scheme, host and port. The port 80 to 443 case of RFC 6797 §8.3 (the same host's http on port 80 becomes https on port 443) is the one move allowed; that section also keeps a non-default port when upgrading, which this rule refuses as another port. The JDK's Redirect.NORMAL refuses https to http (E6, V17).
  - Today the resolver follows the same host's move to https, so refusing it would leave such an agent with no skills at the next restart (activate :124-137) (E6). Only the card read depends on it: calls go to the registered address (directory.register, A2aAgentIngestionService.java:85, :128), and A2aAdapter's client follows no redirects (A2aAdapter.java:56-58, the JDK default Redirect.NEVER) (V17).
  - An agent registered today at an address that redirects in any other way (another host or port) gets no skills from the next restart, and its detail and health views show it unreachable (tryFetchCard, A2aAdminController.java:188, :208) (V17).
- **Rejected.**
  - Keeping the resolver.
  - B refusing cards that list a name twice.
  - A strict same-origin rule that refuses the same host's move to https (E6).
  - Keeping the imported card's pins across a restart: they would claim the agent declares what it doesn't serve (O2).
  - One cap on the whole import body: one large card would refuse its small neighbours (O2).

**17. Templates and change notices.**
- **Templates** are listed and pinned only, in their own try, under Decision 6's rule. They are published in M14.
- **New consumers.** Prompt and resource change consumers are added beside the tools consumer (McpSessionManager.java:102-105).
- **One re-list worker** takes all three notice kinds:
  - it coalesces notices per server;
  - it takes the manager's monitor;
  - it skips replaced or closed sessions;
  - it audits the actual notice name (today :339-340 always says tools).
- **The handler is not made synchronized:** blocking on the SDK's notification thread can deadlock.
- **Nothing relies on notices:** live servers have sent none ever (126 Alpha Vantage and 87 broker listings, 0 notices).
- **Basis.** MCP list_changed notices are optional hints. A full listing at connect is authoritative.
- **Rejected.** A synchronized handler; making pins depend on notices.

**18. Descriptor and door signatures stay as they are.**
- CapabilityDescriptor and the doors' tool specs are unchanged.
- M5 reads the current pin from the snapshot by key.
- **Basis.**
  - The registry is rebuilt from mcp_* rows at startup (McpCapabilityRegistrar.java:69-112), before any listing, so a pin on the descriptor would be null after loadFromDatabase.
  - The doors' signature maps drive the broadcasts (HttpMcpServerInitializer.java:265-373).
- **Rejected.** B's nullable pin on the descriptor; C's 7 fields plus mcp_* columns.

**19. Server-level declarations.**
- **One SERVER row per MCP server,** pinned over {name, title, instructions}. Name and title come from serverInfo; instructions from getServerInstructions().
- **Recorded beside the pin:** serverInfo.version. The agreed protocol version goes on mcp_server and the sync row.
- **Instructions** are stored up to 64 KiB (the pin covers all of them), masked (Decision 37), and are never passed to agents.
- **Basis.**
  - Trail of Bits pins server instructions separately.
  - Instructions are model-facing text a server can change, like a description.
- **Rejected.** A's version-only approach; B's separate table of sources.

**20. Five tables.** intent_capability_snapshot, intent_capability_definition, intent_capability_event, intent_capability_sync and intent_capability_result_check (section 4).
- **Conventions:** intent_* names, uk_<table>_<what> keys checked at startup (RunStore.java:74-81), native upserts, UUIDs assigned in code, UTC LocalDateTime, plain strings, text columns, schema ws_agentic_security, ddl-auto update.
- **Basis.** The intent table conventions (RunStore.java:74-81, IntentRunRepository.java:19-26).

**21. Event types.**
- **Types:**
  - NEW;
  - CHANGED;
  - REDECLARED: the same pin, but the recorded part of a SERVER or CARD changed;
  - RETURNED;
  - GONE;
  - REMOVED;
  - MOVED: the endpoint fingerprint changed;
  - FORMAT_UPGRADED is reserved.
- **CapabilitySnapshotChangedEvent** (tenant, protocol, owner, sync id, counts per type) is published after each commit that wrote events. It is M4's input.
- **Basis.**
  - M4 drafts only new or changed capabilities (plan :401).
  - M3 pre-fills renamed servers by pin and keys labels by endpoint (plan :386).

**22. Endpoint fingerprint.**
- **The digest** is the s256 of the normalised scheme://host:port/path:
  - lowercase scheme and host;
  - default port written out;
  - empty path becomes "/";
  - query, fragment and userinfo dropped.
- **Computed in memory:**
  - MCP: from the decrypted runtime URL (ServerConfigService.buildRuntimeUrl :616, used at :341), once at connect;
  - A2A: from the agent's base URL.
- **Kept on the MCP session (E3).** McpSession gains the endpoint digest and origin, set at connect. The notice path has no configuration in scope (handleSouthboundCapabilityChange takes only the server name), so it reads them from the session: a re-list carries the same endpoint as its connect and never writes a spurious MOVED.
- **Stored:** the digest and the origin only.
- **Basis.**
  - Plan :386: the registration key includes the endpoint.
  - Trail of Bits keys a server by transport and URL.
  - API keys travel in query strings (the encrypted-URL work).

**23. Kind checks.**
- At the registry lookups (HopOrchestrator.java:915 tools, :1613 skills, :1934 prompts, :2231 resources), a descriptor of another kind reads as not found, with today's words and record (CAPABILITY_NOT_FOUND).
- The approved-run check (:1309-1321) also compares kinds.
- **Basis.**
  - The registry is one map keyed by public name in which the last entry wins (CapabilityRegistryService.java:42-52).
  - MCP names are server_tool and A2A names agent.skill, and server names may contain '_' (plan :894). So a tool and a skill can collide, and the doors register handlers only for their own kind (CapabilityRegistryService.java:92-94).
  - The agent-to-agent door takes the capability name from message.metadata.skillId (A2aInboundController.java:161-168) and builds a SKILL hop with it (:175). Every path checks the caller's grants before its lookup (HopOrchestrator.java: tools :881-883, skills :1574-1594, prompts :1899-1901, resources :2196-2198), and grants are kept per kind (AgentCapabilityFilterService.java:221-229), so a tool's name is never a granted skill. Two cases follow (E11, V19):
    - a caller tied to a registered agent (by its session, or on the skill path by its verified client name, which A2aRequestContextFactory.java:56 sets to the workload's agent id) is refused as not permitted (CAPABILITY_NOT_ALLOWED) before the lookup, today and after M2; the kind check is never reached for it;
    - a caller the gateway can't tie to an agent reaches the lookup. Today a tool's published name sent there reaches the TOOL descriptor at the skill lookup (HopOrchestrator.java:1613), goes through the policy check as a skill and then fails in the MCP adapter, which can't run skills. After M2 it reads as not found, not only on a name clash.

**24. Duplicates within one listing.** The last one wins, with a note.
- **Basis.** The registry precedent (CapabilityRegistryService.java:42-52).
- **Rejected.** B failing the whole sync. That would freeze pins while the registry serves the last entry.

**25. Formats are released contracts.**
- A golden digest file plus CapabilityPinContractTest.
- A projection change means a new tag, never an edited golden.
- Offline pins for M3: OfflinePins.pinsOf(saved tools/list or card JSON) runs the same projections.
- Adding these tests to the CI safety net's required list is the owner's decision (open item 2, section 12).
- **Basis.** Pins must be reproducible offline for M3's reference pack (plan :386).

**26. Writer mechanics.**
- **One worker per JVM.**
- **The listing sequence.** ListingSequence (J/capabilityRegistry/event) is a process-wide counter. Protocol code takes the next value when a listing completes: for MCP when fetchAndCacheTools returns, for A2A when the card fetch returns or the import entry is read. A removal takes one when it is published.
- **The stale-listing guard is in memory only (E1).**
  - CapabilityPinner keeps, per (tenant, protocol, owner), the last sequence it applied.
  - The map starts empty at every boot, so the first listing of each owner after a restart always applies.
  - An event below the owner's last applied value is skipped: its sync row gets applied=false and the note "An older listing arrived late and was skipped.".
  - The map is updated only after the event's transaction commits.
  - Why in memory: the race it guards happens inside one JVM, when an update's commit lands after a later notice's listing. The counter restarts at 1 on every boot, so comparing with stored sequences would skip every listing after a restart, and record nothing new, until the counter caught up.
  - listing_seq on the sync row is kept for diagnosis only and never read back.
  - Order across several instances is M18's.
- **One owner at a time (NEW-5).** The guard check, the write and the guard update run under a per-owner lock. So a removal applied on the publishing thread (queue full) and the worker never interleave for the same owner.
- **One TransactionTemplate per event,** PROPAGATION_REQUIRES_NEW, 10 s timeout (E2). The result checker's upserts use REQUIRES_NEW too, 5 s.
- **Native upserts,** so replaying the same listing gives the same final state.
- **Basis.**
  - The connect path holds the manager's monitor, but an update's commit can land after a later notice. The sequence guard keeps the newest listing.
  - Spring 6.1's afterCompletion and afterCommit javadocs (spring-tx 6.1.13 runs AFTER_COMMIT listeners in afterCompletion; Decision 8, V5): only a new transaction commits from an after-commit callback.
- **Rejected.**
  - Comparing with stored listing_seq (E1).
  - Seeding the counter from the stored maximum, or a database sequence: both carry order across processes, which the guarded race doesn't need, and add a read or a round trip per listing.

**27. Injection.**
- **Constructor injection for required collaborators:**
  - A2aAgentIngestionService gains the fetcher and the event publisher;
  - ServerConfigService gains the publisher.

  Their tests change on purpose. ingestFromCard also gains the posted card (Decision 16), so its test calls change.
- **A setter for the optional observer** on McpClientService.
- **The McpAdapter and HopOrchestrator constructors are untouched,** so FinanceGoldenNetTest is untouched.
- **No injection for KnownSecrets** (Decision 37). It is a static, process-wide holder: Logback creates its converters itself, outside Spring, so the values must be reachable without the container. No constructor changes, and the 8 tests that build GatewayAuditService directly stay as they are.
- **Executors are beans** (SetupExecutors), so a database test can replace the pinner's with one that refuses every task (Stage 3).
- **Basis.** The setter precedent at HopOrchestrator.java:282-283. "new McpAdapter(" and "new HopOrchestrator(" appear in 11 test files.

**28. CapabilityResult gains one component,** `structured` (Object, opaque to the spine), plus withStructured.
- The MCP payload stays List<Content>.
- The A2A door re-parses the payload with A2aReply.
- **Basis.** Only CapabilityResult itself calls its constructor (grep for "new CapabilityResult(" shows no other caller, CapabilityResult.java:26-61), and the payload casts stay valid.

**29. What M2 stores (E4).**
- **M2's own tables and its log lines never store:**
  - any URL part beyond the origin: path, query or userinfo;
  - headers, server_config, tokens;
  - exception text and validator messages;
  - result values and _meta.
- **M2's stored declarations** (definition_text; declared_text, which holds server instructions and card bodies) keep what a server or agent declared, masked before storing (Decision 37).
- **The tool-call audit record** keeps storing the tool's result, as today (GatewayAuditService.java:371-401 stores {"content": ...}, NEW-7). From Stage 6 it also keeps an uncarried structured part and the error flag (Decision 12).
- **The order makes it safe.** Every audit record is masked from Stage 2 on, before Stage 6 adds anything. So M2 never stores an unmasked configured credential.
- **Existing leaks.**
  - Stage 2 stops three copies at their source:
    - the session row's server_url becomes the address without query or userinfo (McpSessionManager.java:169);
    - the Test Connection INFO log names only the origin (:252-253);
    - the startup INFO line for each auto-connect server names only the origin (McpClientInitializer.java:53, V13). It runs before connect, so the masking converters don't know the values yet, and an address saved before address encryption still holds the key in plain text and keeps working (ServerConfigService.buildRuntimeUrl :616-640 decrypts only what is encrypted; getStartupConfigs :213-215 is a plain read).
  - Stage 2 also masks every record and log line written from then on (Decision 37).
  - Copies stored before Stage 2 stay as they are until the owner decides (open item 1, section 12): the session rows' server_url, the rate-limit records and older log lines.
- **Basis.** OWASP Logging Cheat Sheet: never log secrets. OWASP Secrets Management Cheat Sheet: keep secrets out of records. Nothing reads the stored URL back (grep: the only use is the builder at :169).
- **Rejected.** The first draft's flat "result values are never stored", which Decision 12 contradicted (E4).

**30. No setup API in M2, except one read-only route (changed in plan Step 26).**
- M4 owns /api/admin/intent/setup (plan :403): every change to the setup goes there.
- Plan Step 26 adds GET /api/admin/intent/declarations, /declarations/owner and /declarations/history: the owners kept, one owner's items with their kept definitions and last listing, and one item's events. They sit behind the admin sign-in (AdminRoutes.INTENT), read only the admin's own tenant, and change nothing. The dashboard's server detail reads them.
- M3 reads pins through CapabilitySnapshotStore and OfflinePins.
- **Rejected.** C's SetupController.

**31. Logging.**
- One INFO line per applied sync: owner, counts per event type and per-kind outcomes.
- WARN for drops and failures, rate-limited.
- Declared text only at DEBUG.
- Result values never logged.
- Every log line, the gateway's and its libraries', passes the masking converters (Decision 37).

**32. No backfill, and reads never write.**
- None of these writes a row:
  - startup loadFromDatabase;
  - probe and Test Connection;
  - tryFetchCard (detail and health reads);
  - any GET.
- The first listing after deployment creates the rows.

**33. Live checks and the Alpha Vantage budget.**
- Only Stages 4, 6 and 8 use Alpha Vantage, at about 3-6 calls each, and at most two of those stages per day (25 calls a day) (NEW-3 renumbers the result stage to 6). Stage 5's one attack turn (V8) may add up to that many again, so it runs on a day with at most one other of those stages (NEW-11).
- Stage 7's live calls use the broker's check tools after the user's Watch only switch, and a loopback end-to-end test also proves it automatically.
- **What gets counted (E9).** The checker and its observer arrive in Stage 7, and nothing is backfilled (Decision 32). So Alpha Vantage results are counted from Stage 7 on: Stage 8's live turns are the first counted, and Stage 6's turns never are.
- The full report card runs on a fresh day.

**34. Precondition.**
- Gateway M1 Commit 5 and the agents repository's staged M1 work are committed before Stage 1.
- **Re-anchor first (O10).** Then every file:line in this design and in section 11's plan text is re-checked against the tree M1's last commit leaves, because later stages edit by line. Lines already moved once after the first draft: GatewayAuditService auditClientToolInvocation (:364-393), the skill and prompt marker (:979-985), the 'system' tenant fallback (:2708-2716), the save (:2725-2726); HttpMcpAuditFilter's initialize read (:505-512). Moved again during the second pass (NEW-7): GatewayAuditService auditClientToolInvocation (now :371-401), the marker (:987-993), the 'system' fallback (:2737-2745), persist's fit and save (:2754-2755), persistPdp's fit (:2789); AuditColumns (fit :46-79 and :82-102, keeping :179); HttpMcpAuditFilter's initialize read (:516-523); R/application.yml's intent block (now :156-173); AG/mcp_tools.py `_result_text` (:159-166), its call and result line (:196-197) and the schema read (:244-245).

**35. Ratchet hygiene.**
- Files under J/intent/setup use neutral words.
- No string literal contains lookup, peer, console, share, price, market, news or symbol.
- No @Order annotation, and no "order" token (use "sequence").
- The events live outside intent, and protocol code doesn't import intent.
- GatewayAuditService.java and BuiltInRecognizers.java are in the ratchet's scope (NeutralityRatchetTest.java:478-480), so the masking code and the new recognizer use neutral words too.
- No new rows in neutrality-allow.tsv.

**36. Effort L, 8 stages, each one commit in one repository.**
- Stage 5 is the agents repository's only commit.
- **It lands before the gateway sends whole results (NEW-3).** Stage 5 teaches the sample agents to read the error flag and the structured part (Decision 38). Stage 6 then starts sending them. So no window opens in which the agents' model reads an internal object dump. In the first draft this commit came after the results stage.
- **Basis.** Parallel change (expand, then contract): readers learn a new field before the writer sends it.
- **Rejected.** An M2a/M2b split: the stages already give reviewable slices, and a split would duplicate the regression bar. Keeping the agents' commit after the results stage (E8).

**37. Known credentials are kept out of records and logs (NEW-1, E4).**
- **KnownSecrets** (J/common/crypto/KnownSecrets.java, Stage 2) holds, in memory only, the plaintext credential values of the tool servers the gateway talks to.
- **Where the values come from.** The runtime configuration passed to McpSessionManager.connect (:58) and probe (:228), read at their start, before any network call. That covers startup connects, admin create, update, enable and reconnect, and Test Connection of saved and unsaved configurations. It learns:
  - URL query values under secret names, and a userinfo password;
  - header values under secret names, plus the token after a scheme word (Bearer, Basic, Token);
  - top-level server_config string values under secret names.
- **Nothing before connect prints an address in full (V13).** The one log line that runs before connect and prints a stored address, McpClientInitializer.java:53, names only the origin from Stage 2 (Decision 29).
- **One list of secret names (NEW-6).** The rule is ServerConfigService's (:29-32, :519-522), moved into KnownSecrets.isSecretName. ServerConfigService.isSecretHeaderKey now calls it, so storage encryption and masking can't drift apart.
- **Only values of 8 characters or more.** GitLab masks only CI variables of 8 or more characters; shorter values would hit ordinary words.
- **Kept until restart.** A deleted server's values stay too, since late records can still carry them.
- **mask(text)** replaces each value, raw and URL-encoded, longest first, with "[credential removed]". A text holding no known value comes back as the same instance.
- **Where it applies (records and logs only):**
  - GatewayAuditService.persist, just before AuditColumns.fit (:2754, NEW-7): every String field of the record (every short column such as capability_name, which holds a server-declared resource address for resource reads, :453 and :482; the error text; the comment; the decision reasons), every agent role, and every JsonNode field (request and response payloads and error data: every string value and member name in the tree), of every record whatever its source, since an agent can repeat a tool's reply. Masking before fit matters because fit copies a cut column's full value, up to 2048 characters, into the request payload under valuesCutToFit (AuditColumns.java:36, :46-79, :179); masked first, that copy is masked too (V12);
  - GatewayAuditService.persistPdp, before AuditColumns.fit (:2789, NEW-7): every String field and the decision context, so a cut pdp_resource that fit copies into the context (AuditColumns.java:82-102) is masked too (V12);
  - M2's stored declarations, definition_text and declared_text. The pin is computed over the declaration as read. When masking changed the stored text, the definition row gets the note "A credential in the declaration was removed before storing; the fingerprint covers the declaration as read.";
  - the egress classifier's input, live and on reprocess (Decision 12), with the marker as a SECRET finding (a known_credential recognizer in BuiltInRecognizers.secrets, :160-168). The detector is also listed in the built-in detector catalog, ClassifierRuleService.BUILTIN_DETECTORS (:183-201), as DetectorInfo("known_credential", "SECRET", "RESTRICTED", "Configured tool-server keys and passwords"), so the Rules page shows it and an admin can tune it like every other built-in detector (PostProcessorRuleService.effectiveDetectors :246-265, requireKnownDetector :347-353) (V14);
  - every log line: two Logback converters, registered in R/logback.xml, mask the message and the exception text. The log format is unchanged.
- **Never applied to what agents and the console receive.** A tool's reply reaches the agent as the tool sent it, as today (risk 15). *Changed on 2026-12-27:* the credentials the gateway sends a tool server or an agent with a call are taken out of what that server or agent answers, errors included, where the answer arrives. So the agent, the console and the assistant's AI model no longer receive them; everything else in a reply still reaches the agent as it was sent.
- **Older copies** are the owner's decision (open item 1, section 12).
- **Basis.**
  - OWASP Logging Cheat Sheet: exclude secrets from logs. OWASP Secrets Management Cheat Sheet: keep secrets out of records.
  - CI systems (GitHub Actions, GitLab) replace known secret values in job logs with a marker. Matching exact known values can't miss one the gateway holds and flags nothing else.
  - Five audit rows already repeat the Alpha Vantage key from its rate-limit reply (the results-path review).
- **Rejected.**
  - Pattern-only masking: an Alpha Vantage key is 16 plain characters, below the classifier's 20-character rule (BuiltInRecognizers.java:32).
  - Leaving it to a separate fix after M2: Stage 6 would add stored copies first (E4).
  - Masking what agents receive: that changes Decision 11's result path, which the review didn't open.

**38. How the sample agents read tool results (E8).**
- **Today.** `_result_text` (AG/mcp_tools.py:159-166, called at :196, NEW-7) joins the text blocks and, when there is none, falls back to str(res), the Python object dump. After the gateway sends whole results, that dump would show the agents' model internal field names, the structured values and the error flag.
- **Stage 5 changes `_result_text` (V9).** It reads the same parts as the gateway's egress text (Decision 12), joined by "\n" in this sequence:
  - text blocks, as today;
  - an embedded resource's text (`c.resource.text`, mcp-types 2.0.0 EmbeddedResource);
  - a resource link as its name and uri (ResourceLink);
  - the structured part's compact JSON (`json.dumps(value, ensure_ascii=False, separators=(",", ":"))`) when no text block carries it, by Decision 12's rule (a text block that parses to the same JSON, or the single-member wrapper whose string value equals a text block);
  - with none of these: "The tool returned no text.";
  - a result flagged as an error: "The call did not succeed: " followed by the above, or "The call did not succeed." when there's nothing (V8);
  - it reads `is_error` and `structured_content` (mcp 2.0.0, the library the agents run) and falls back to `isError` and `structuredContent`, like the schema read at :185-187.
- **Two senders flag an error (V8).** The gateway's own refusals (denied, waiting for approval, not connected) already reach agents with the flag (ToolCallOrchestrator.java:42-43; HopOrchestrator.capabilityError :2590-2598; IntentRulesOrchestrationTest:236-239). From Stage 6 a tool's own errors carry it too. So the words name neither the tool nor the gateway, and a refusal keeps its full text after them, for example "[-33020] ... Do not retry it." (HopOrchestrator.java:98-99).
- **Stage 5 also keeps result text out of the agents' logs (V10).** The result line in mcp_tools.py (:197) logs the tool name, the result's length and whether it was flagged as an error; agent_brain.py:276 logs the tool name and the result's length; the opt-in test modes' result lines (mode_hooks.py:214, :304, :357) log the same as agent_brain.py. The agents can't replace exact credential values, since they don't hold the gateway's tool-server keys, and from Stage 6 a reply that repeats a key in its structured part would otherwise become new copies in their log files. The agents' REPLY lines (agent_server.py:50 and the billing and refund agents) log the model's own reply and stay (risk 15).
- **Basis.**
  - MCP 2025-06-18 tools: a tool's own error comes back in the result with isError, so the model can see it and correct itself. mcp-types 2.0.0's CallToolResult says the same.
  - A structured result is the JSON a text block would carry (the spec's backwards-compatibility rule).
  - langchain-mcp-adapters raises a ToolException for an isError result instead of passing it on as plain text.
  - The gateway forwards every block today (ToolCallOrchestrator.java:45). An agent that read fewer parts than the egress check would read less than what was checked, and a result whose only block is an embedded text resource would read as no text (V9).
  - OWASP Logging Cheat Sheet: keep secrets and sensitive data out of logs, and record that the event happened (V10).
- **Rejected.** Leaving str(res); raising an exception, since the agents' tool loop passes text back to the model (agent_brain.py's tool_result); "The tool reported an error:", which would blame the tool for the gateway's own refusals and call a hold an error (V8).

## 2. Contradictions (the critic's 10, in its sequence, and one the checker found)

1. **Canonical form.** RFC 8785 in-house (Decision 2). CanonicalJson stays for its current uses only.
2. **Absent, null and empty.** One rule for both protocols (Decision 3). A2A's "null, absent and [] are the same" falls out of it. {} is kept in both.
3. **Card-level pin.**
   - url is in, because it is where calls go.
   - version is out: recorded, and a bump is REDECLARED.
   - signatures are out: their headers are recorded, and M4 verifies them.
   - Basis: Chrome (plan :189) and A2A 1.0 §8.4.
4. **Pin basis: raw or record (plan :370 vs :900).** Decision 1. Records for MCP, raw for A2A. The plan's lines get one wording (section 11).
5. **Admin removal vs GONE.**
   - Delete reaches the registrar only via removeServer (ServerConfigService.java:168 → McpSessionManager.java:485), which every disconnect also uses.
   - So REMOVED comes from an event after the config row's delete (:175), applied after commit in a new transaction.
   - removeServer marks nothing.
6. **When outputSchema is shown.** Never in M2. M5 shows it only for approved pins with conforming results (plan :417, :422).
7. **Mismatch: isError vs record-only.** Record-only. A mismatch never changes the result or its error flag. The isError that reaches agents is only the tool's own.
8. **The A2A event.**
   - Published on admin add, import and remove, after commit; not at startup.
   - The doors' listeners diff MCP kinds only, so they stay silent unless the agent's name is also a tool server's name (risk 21) or the doors were already behind the registry (a test proves both cases; V2).
   - The filter cache reload is the point (AgentCapabilityFilterService.java:65-85), and LabelCoverageReport also recomputes (O11).
   - C's and A's premises (that it would broadcast, or that it is unneeded) are wrong; it broadcasts only in the same-name case (NEW-9).
9. **2024-11-05 vs 2025-11-25.** These are different hops, so there's no conflict.
   - 2025-11-25 is what the agents ask the gateway's door. HttpMcpAuditFilter.java:516-523 reads it, and the door agrees to at most 2025-03-26 (ServerTransportProvider.java:75-76).
   - 2024-11-05 is the gateway's upstream client default.
   - Decision 14 keeps the upstream version and stores what was agreed.
10. **Citation slips.** Corrected:
    - the console's TS SDK is 1.29.0;
    - A2aMessageMapper.java:113 builds the reply text and :112 picks the state (the plan's :102-103 is stale);
    - the ServerConfigService constructor is :41-51;
    - activate registers at :131;
    - approved-run ok is HopOrchestrator.java:1457;
    - HttpMcpAuditFilter's initialize read is :516-523 (re-anchored, O10, and again after M1);
    - reprocess's raw text is :169-186;
    - GovernedFlowCharacterizationTest:538;
    - GatewayAuditLogRepository :227-236;
    - the agents' result reading is AG/mcp_tools.py:105-112 (`_result_text`), not :43-50 (E8); now :102-109 (NEW-7), and :159-166 after M1's last commit.

    The plan's evidence lines are fixed in section 11.
11. **Stored results vs "never stored" (E4).** Decision 12 stores an uncarried structured part in the tool-call record, while the first draft's Decision 29 said M2 never stores result values. Settled: Decision 29 now covers M2's own tables and log lines, the audit record keeps results as it does today, and every record is masked from Stage 2, before Stage 6 stores anything new (Decision 37).

## 3. Gaps (the critic's 17, in its sequence)

1. **Plan conflict (:370/:243 vs :900; gap table :68).** Decision 1 and section 11. :68 already agrees: fields the library doesn't read remain "not covered" until the library upgrade.
2. **What changed, and how.** Event rows (NEW, CHANGED, REDECLARED, RETURNED, GONE, REMOVED, MOVED) with from and to pins and the changed member names, plus CapabilitySnapshotChangedEvent (Decisions 4, 21).
3. **Conformance per pin; outputSchema kept whole.** intent_capability_result_check (Decisions 11, 20). outputSchema sits whole inside the tool definition (Decision 3), which meets plan :205.
4. **M3's offline pins, today's pins for 12 tools and 4 skills, and the endpoint.**
   - OfflinePins and golden fixtures: verbatim copies of the four live cards and the broker's tools/list capture.
   - CapabilitySnapshotStore reads.
   - EndpointFingerprint (Decisions 22, 25, 30).
5. **No regression bar; "What people see: Nothing".** Section 8, and "What people see" per stage.
6. **Nobody saw Alpha Vantage or broker payloads.**
   - Stage 6's live check writes down the shapes of one result from each: content types, whether structured is present, whether text carries it. Shapes only.
   - Stage 7 counts them from then on; Stage 8's turns are the first counted (E9).
   - No decision depends on the unknown: structured text is appended only when text doesn't carry it.
7. **No definition history; churn unknown.** Append-only definitions and events plus change_count. The two-restart live check measures churn.
8. **Effort; split.** L, in 8 one-commit stages; no M2a/M2b (Decision 36).
9. **Files missing.** Section 7 lists every file; plan :372 is replaced, McpSession.java included (O9).
10. **Stale text in gaps #9 and #10.** Section 11 (:890, :894, :401). Cards are read at startup and on admin add. An import is taken as posted, and after a restart the served card is recorded (Decision 16). Detail and health reads fetch without registering.
11. **Secrets.**
    - Decision 29: M2's tables store only an address's origin and digest.
    - Decision 37: every record and log line written from Stage 2 on has the tool servers' configured credentials replaced by "[credential removed]"; Stage 2 also stops the session-row and probe-log copies.
    - Purging or rewriting the copies stored before that is open item 1 (section 12).
12. **Flapping.**
    - A disconnect, reconnect or config edit marks nothing.
    - The same pin is a no-op.
    - GONE applies only to completed kinds.
    - Stale listings are skipped, by a guard that starts empty at every boot (Decisions 6, 7, 26).
13. **Type confusion.** Kind checks (Decision 23, Stage 8).
14. **Server-level declarations.** SERVER rows (Decision 19).
15. **Thin sources.** No decision rests on mcpproxy-go's preview mirror, the Windows blog or McpToolHashLedger. The bases are the MCP and A2A specs, RFC 8785, OWASP, Trail of Bits, Chrome, Spring's own documentation and the code.
16. **Throwaway-database tests in CI.**
    - CI leaves out only the shared-dev-db and sibling-repos tags (.github/workflows/ci.yml:57). So throwaway-database tests run wherever the runner has PostgreSQL programs, and skip with the reason otherwise (ThrowawayDatabaseTest.java:53-61).
    - The contract also lives in pure unit tests that run in CI anyway: CapabilityPinContractTest, Rfc8785Test, SnapshotDiffTest, SetupGateTest and KnownSecretsTest.
    - Adding the contract test and the setup database tests to the safety net's required list is open item 2 (section 12).
17. **Readers whose numbers move.** Section 8 lists those that move and those that don't.

## 4. Data model

All five tables are in schema ws_agentic_security and created by ddl-auto update. A drop and recreate is fine on the local database.

**intent_capability_snapshot.** One row per declared item, plus one per server and per card.

| Column | Type and meaning |
|---|---|
| id | uuid, assigned in code |
| ws_tenant_name | varchar(255), not null |
| protocol | varchar(16): MCP or A2A |
| owner_name | varchar(255): the server config name or agent name |
| kind | varchar(32): TOOL, PROMPT, RESOURCE, RESOURCE_TEMPLATE, SERVER, SKILL, CARD |
| upstream_key | text |
| upstream_key_s256 | varchar(43) |
| published_name | varchar(512), null for templates, SERVER and CARD |
| pin_format | varchar(64) |
| pin | varchar(43) |
| declared_s256 | varchar(43); equals pin when nothing is recorded beside the definition |
| status | varchar(16): ACTIVE, GONE or REMOVED |
| endpoint_s256 | varchar(43), null |
| endpoint_origin | varchar(512), null |
| first_seen_at, last_seen_at, last_changed_at, status_changed_at | timestamps |
| previous_pin | varchar(43), null |
| change_count | int, default 0 |
| last_sync_id | uuid |

- Unique key: uk_intent_capability_snapshot_key on (ws_tenant_name, protocol, owner_name, kind, upstream_key_s256).
- Indexes:
  - ix_intent_capability_snapshot_owner on (ws_tenant_name, protocol, owner_name, status);
  - ix_intent_capability_snapshot_pin on (pin).

**intent_capability_definition.** Append-only.

| Column | Meaning |
|---|---|
| id | |
| snapshot_id | |
| pin, pin_format, declared_s256 | |
| definition_text | text, masked (Decision 37); null only for a declaration over 1 MiB, which gets a note |
| declared_text | text, masked; SERVER: {name, title, version, instructions cut at 64 KiB}; CARD: the raw card body up to 256 KiB; null for other kinds |
| signature_summary | text; CARD only: [{alg, kid, typ, jku}] |
| first_seen_at | |
| sync_id | |

- Unique key: uk_intent_capability_definition_declared on (snapshot_id, declared_s256).

**intent_capability_event.** Append-only.

| Column | Meaning |
|---|---|
| id, snapshot_id | |
| ws_tenant_name, protocol, owner_name, kind, upstream_key_s256 | copied in for M4's queries |
| event_type | NEW, CHANGED, REDECLARED, RETURNED, GONE, REMOVED, MOVED; FORMAT_UPGRADED reserved |
| from_status, to_status | |
| from_pin, to_pin | |
| changed_members | top-level member names joined by commas, for example "description,inputSchema" |
| sync_id | |
| occurred_at | |

- Indexes: on (ws_tenant_name, occurred_at) and on (snapshot_id).

**intent_capability_sync.** One row per listing applied, skipped or removed.

| Column | Meaning |
|---|---|
| id | |
| ws_tenant_name, protocol, owner_name | |
| trigger | CONNECT, SERVER_NOTICE, STARTUP, ADMIN_ADD, ADMIN_IMPORT, ADMIN_REMOVE; NIGHTLY and CHECK_AGAIN reserved for M4 |
| listing_seq | bigint; for diagnosis only, never read back (the guard is in memory, Decision 26) (E1) |
| listed_at, applied_at | |
| outcomes | for example "TOOL=COMPLETED:133;PROMPT=NOT_OFFERED;RESOURCE=NOT_OFFERED;RESOURCE_TEMPLATE=NOT_OFFERED" (E7) or "SKILL=COMPLETED:1;CARD=COMPLETED" |
| new_count, changed_count, redeclared_count, returned_count, gone_count, removed_count, unchanged_count | |
| skipped_count | items that couldn't be fingerprinted (NEW-2) |
| endpoint_s256, endpoint_origin | |
| agreed_version | the MCP agreed version |
| declared_version | the card's protocolVersion |
| signature_status | |
| applied | boolean |
| notes | fixed plain phrases joined by "; " |

**intent_capability_result_check.** MCP tools that declare an outputSchema; never reset.

| Column | Meaning |
|---|---|
| id | |
| ws_tenant_name, protocol, owner_name, upstream_key_s256, pin | |
| results, conforming, missing_structured, nonconforming, unchecked, tool_errors | bigint counters |
| first_at, last_at, last_conforming_at, last_problem_at | |
| last_reason | fixed token: CONFORMING, NO_STRUCTURED_RESULT, NOT_CONFORMING, TOOL_ERROR, SCHEMA_NOT_CHECKABLE, RESULT_TOO_LARGE |

- Unique key: uk_intent_capability_result_check_pin on (ws_tenant_name, protocol, owner_name, upstream_key_s256, pin).
- A new pin means a new row, and old rows stay as history.

**Fixed notes** (plain, no identifiers):
- "The listing didn't finish, so nothing was marked as gone."
- "A name was listed twice; the last one was kept."
- "A skill without an id was left out."
- "The agent's card couldn't be read."
- "The card lists a name twice, so it wasn't fingerprinted."
- "A declaration was too large to keep; only its fingerprint was kept."
- "A declaration couldn't be put in standard form, so it wasn't fingerprinted." (E3)
- "A credential in the declaration was removed before storing; the fingerprint covers the declaration as read." (Decision 37)
- "An older listing arrived late and was skipped."
- "The same agent name is used by another customer; each keeps its own record."
- "The server's instructions were cut to 64 KiB for storage; the fingerprint covers all of them."

## 5. Algorithms

**5.1 RFC 8785 (Rfc8785.java).**
- **Input.** A Jackson JsonNode. Projections are built as ObjectNode. Raw cards are read with STRICT_DUPLICATE_DETECTION.
- **Objects.** Members sorted by String.compareTo (UTF-16 code units). No whitespace.
- **Strings.**
  - `"` and `\` are escaped.
  - U+0008, U+0009, U+000A, U+000C and U+000D use \b \t \n \f \r.
  - Other U+0000-001F use \u00xx in lowercase hex.
  - Everything else is raw UTF-8, including '/', U+007F and U+2028/2029.
  - A lone surrogate throws.
- **Numbers.**
  - Every numeric node becomes an IEEE double (BigInteger and BigDecimal via doubleValue; integers past 2^53 round as I-JSON does).
  - NaN and Infinity throw (a BigDecimal such as 1e400 becomes Infinity).
  - Zero of either sign is written as "0".
  - Otherwise, ECMAScript Number::toString (ECMA-262 §6.1.6.1.20). Take the shortest round-trip digits d1..dk and the decimal exponent n from Double.toString(|x|). Then:
    - k ≤ n ≤ 21: the digits followed by n−k zeros;
    - 0 < n ≤ 21: the digits with a point after the n-th;
    - −6 < n ≤ 0: "0." then −n zeros then the digits;
    - else: d1, then "." and d2..dk if k > 1, then "e", the sign and |n−1|.
  - A leading "-" for negatives.
- **A throw is contained per item (E3).** The projections catch it for the one item and list its key as skipped (5.4); it never reaches a registration.
- **Runtime guard.** If Runtime.version().feature() < 19, the first use throws, with "This runtime can't produce the standard form".
- **Tests:**
  - the RFC's Appendix B values, typed into rfc8785-numbers.tsv (for example 1e21 → 1e+21, 1e-7 → 1e-7, 0.000001 → 0.000001, 333333333.3333333, 9007199254740992, 5e-324, 1.7976931348623157e+308, -0 → 0);
  - the §3.2.3 sample object, byte for byte;
  - the §3.2.3 key-sorting example.

**5.2 Digests and format tags.**
- s256(b) = base64url(SHA-256(b)) with no padding.
- pin = s256(JCS({"definition": D, "format": F})).
- declared_s256 = s256(JCS({"definition": D, "format": F, "recorded": R})) when R exists (SERVER, CARD); otherwise it equals pin.
- upstream_key_s256 = s256(UTF-8(key)).
- endpoint_s256 = s256(UTF-8(normalised endpoint)).
- Digests are computed over the declaration as read, before the stored texts are masked (Decision 37).
- A projection change gets a new tag (for example mcp.tool/2) and a FORMAT_UPGRADED event, never a silent change.

**5.3 Projection per kind (the empty rule from Decision 3 applies at every named member).**

| Kind | Format | Upstream key | Published name | Pinned members | Recorded beside the pin |
|---|---|---|---|---|---|
| TOOL | mcp.tool/1 | tool name | server_tool (McpCapabilityRegistrar.buildPublicName, :323-325) | name, title, description, inputSchema {type, properties, required, additionalProperties, $defs, definitions}, outputSchema (whole map), annotations {title, readOnlyHint, destructiveHint, idempotentHint, openWorldHint, returnDirect} | none |
| PROMPT | mcp.prompt/1 | prompt name | registry name | name, title, description, arguments [{name, title, description, required}] in declared sequence | none |
| RESOURCE | mcp.resource/1 | uri | registry name | uri, name, title, description, mimeType, annotations {audience as wire strings, priority} (size left out) | none |
| RESOURCE_TEMPLATE | mcp.resource-template/1 | uriTemplate | none until M14 | uriTemplate, name, title, description, mimeType, annotations | none |
| SERVER | mcp.server/1 | "server" | none | serverInfo.name, serverInfo.title, instructions | serverInfo.version |
| SKILL | a2a.skill/1 | skill id | agent.skillId (A2aCapabilityRegistrar.publicName, :64-66) | id, name, description, tags, examples, effective inputModes and outputModes (the skill's own when non-empty, else the card's defaults), effective security (the skill's securityRequirements or security, else the card's, value as declared) | none |
| CARD | a2a.card/1 | "card" | none | every top-level member except signatures, skills and version | version, signature headers, signature status |

- _meta is ignored everywhere.
- Everything below a named member is kept exactly. For example, an outputSchema's own nulls and its property sequence inside arrays are kept, and keys are sorted by RFC 8785.
- Neither the gateway's owner name nor the fetch address is in any projection, so the same card under another agent name or base URL gives the same SKILL and CARD pins, and a serverInfo.name change moves only the SERVER pin (O7, tested in Stage 1).

**5.4 Listing outcomes and the completed-sync rule.**
- **MCP, per kind:**
  - COMPLETED(n): the list call returned;
  - NOT_OFFERED: the kind isn't advertised after a successful initialize, or the server answered -32601 or "does not provide". This counts as a completed empty listing;
  - FAILED: that kind's call threw;
  - NOT_RUN: every advertised kind after the first call in the one try that threw (FAILED, or NOT_OFFERED from a "not supported" answer, which also ends the try: one catch, McpSessionManager.java:326-329). A kind the server doesn't advertise is NOT_OFFERED whatever happened to the others, since capabilities come from initialize (Decision 6, V4);
  - null capabilities: every kind NOT_RUN.
- **MCP templates (E7):**
  - resources not advertised: NOT_OFFERED, with no call; a completed empty listing, so template rows go GONE with the resources';
  - resources advertised and RESOURCE COMPLETED, or NOT_OFFERED by the server's answer: listed after the main try, in their own try, giving COMPLETED(n), NOT_OFFERED or FAILED; a failure there leaves the other kinds' outcomes as they are;
  - RESOURCE FAILED or NOT_RUN: NOT_RUN.
- **A2A:**
  - SKILL and CARD are COMPLETED together when the card was fetched or posted, parsed and registered;
  - FETCH_FAILED, UNREADABLE and SKIPPED (a name listed twice) complete nothing. A failed startup fetch still writes its sync row with that outcome and no items (section 6, V22).
- **Items that couldn't be fingerprinted (E3, NEW-2).** The projection skips the one item, lists its key as skipped in the event, and the sync row counts and notes it. The kind still counts as completed for the other items.
- **The GONE rule.** For each completed kind (NOT_OFFERED included), ACTIVE rows of that kind missing from the listing become GONE, except rows whose keys the event lists as skipped, which are left exactly as they are. Rows of kinds that didn't complete are untouched.
- **Today's behaviour is unchanged:**
  - the registry is still rebuilt from whatever the session holds;
  - a fresh session that fails to list registers nothing;
  - audits are as before.

**5.5 Applying a sync.** SnapshotDiff is pure, and CapabilitySnapshotStore writes each event in one new transaction (PROPAGATION_REQUIRES_NEW, 10 s).
1. Check the gate. A blank tenant writes nothing and warns once per owner.
2. Take the owner's lock (NEW-5). If the event's sequence is below the owner's last applied sequence in the pinner's in-memory map, write a sync row with applied=false and the note "An older listing arrived late and was skipped.", then stop. The map starts empty at every boot, and stored listing_seq values are never read (E1).
3. Load the owner's rows with one query by (tenant, protocol, owner).
4. For each item of a completed kind (duplicates: last wins, with a note):
   - No row: insert ACTIVE, a definition row (masked texts) and a NEW event.
   - Same pin and ACTIVE: update last_seen_at and last_sync_id. If declared_s256 differs, insert a definition row and a REDECLARED event.
   - Different pin and ACTIVE:
     - update pin, previous_pin, change_count+1 and last_changed_at;
     - insert a definition row if its declared digest is new;
     - write a CHANGED event with changed_members, the top-level members whose canonical text differs.
   - GONE or REMOVED: set ACTIVE and write a RETURNED event, with first_seen kept. If the pin differs, the event carries changed_members and the change_count is incremented.
5. Apply the GONE rule (5.4), leaving skipped keys untouched.
6. If the endpoint digest differs from the owner row's, write one MOVED event on the SERVER or CARD row, and update endpoint columns on all the owner's rows. MCP events carry the endpoint kept on the session since connect (Decision 22).
7. Write the sync row with counts, notes, versions and signature status.
8. Commit. Then record the event's sequence as the owner's last applied one, release the lock, and, if any event was written, publish CapabilitySnapshotChangedEvent.
9. A removal, under the owner's lock and in its own new transaction, sets every row of the owner to REMOVED with REMOVED events, writes an ADMIN_REMOVE sync row, and records its sequence for the guard. When the queue is full it runs on the publishing thread, inside the admin's after-commit callback; REQUIRES_NEW is what makes it commit there (E2).
10. If the transaction fails, log a WARN and leave the guard map as it was. The next full listing converges, because the compare is against stored state. A removal has no next listing (risk 4, V3).

**5.6 Returns, renames, moves.**
- **Returns** keep first_seen.
- **A gateway-side server rename** is a delete and create: the old owner goes REMOVED, and the new owner gets NEW rows with the same pins. M3 pre-fills from same-pin labels.
- **An upstream tool rename** means a new key: the old row goes GONE and the new one is NEW (the name is part of the contract).
- **An upstream serverInfo.name change** changes only the SERVER pin.
- **A new address** is a MOVED event, which M3 uses to stop label inheritance.
- **The same agent name in another tenant** gets separate rows plus a note.
- **An imported agent after a restart** is recorded from the card it serves; differences from the posted card are CHANGED events (Decision 16).

**5.7 Agent cards and skills.**
- **Fetch (activate, ingest):**
  1. AgentCardFetcher returns the raw text and the AgentCard parsed as the resolver does. Redirects follow Decision 16's rule: same origin, or the same host's move from http:80 to https:443, at most 3. Any other target is refused with "The agent's card address redirects to a different server or to an unencrypted address, which isn't allowed.", and a fourth redirect with "The agent's card address redirects too many times." (E6, V23).
  2. Registration runs as today (A2aCapabilityRegistrar.register skips blank ids, :38-39).
  3. On success, A2aDefinitions projects SKILL and CARD items from the raw text, read with strict duplicate detection, one item at a time.
  4. A CapabilitySyncEvent is published, in its own try, with the trigger, tenant, agent id, endpoint, sequence, declared protocolVersion and signature summary.
  5. **A failed startup fetch (V22).** When activate's fetch fails or its card can't be read, its catch (A2aAgentIngestionService.java:133-136) still logs as today and also publishes, in its own try, a STARTUP CapabilitySyncEvent with the outcome FETCH_FAILED or UNREADABLE and no items. It takes its listing sequence when the fetch returns, as a good fetch does (Decision 26). Only its sync row is written, with the note "The listing didn't finish, so nothing was marked as gone." or "The agent's card couldn't be read.": nothing completes, nothing goes GONE and no MOVED is written. A failed registration and a failed admin add publish nothing; the admin sees the refusal. Basis: the MCP path already records a failed listing (auditClientToolsListFailed in fetchAndCacheTools' catch, McpSessionManager.java:326-329), and a sync history that keeps failed runs beside good ones shows when an agent's card stopped being readable.
- **Import (O2):**
  1. A token walk over the posted body marks each entry in which some object repeats a member name.
  2. Each entry's compact JSON is measured; over 256 KiB, that entry's result is "The agent's card is larger than 256 KiB." (V23) and the others go on.
  3. The entry is copied before fillSpecDefaults (A2aAdminController.java:111) into PostedCard(asPosted, namesRepeated) and passed to ingestFromCard (:113).
  4. Pins come from asPosted; when namesRepeated, pinning is skipped with "The card lists a name twice, so it wasn't fingerprinted." and registration goes on.
- **At the next restart (O2):** the imported agent is re-activated from its served card (SelfDescribeAgentSource :30-39 lists it, AgentSourceReconciler :64 activates it), and the STARTUP sync replaces the ADMIN_IMPORT pins; differences are CHANGED events with their member names; a failed fetch completes nothing and writes only its sync row (step 5).
- **Signature summary:** decode each signatures[].protected (base64url JSON) and keep alg, kid, typ and jku, each up to 256 characters. Nothing is verified or fetched.
- **An unreadable card** (including v0.3 OpenAPI-style securitySchemes) is not registered, as today, and its sync row says so.

**5.8 Result path (MCP).**
- **McpClientService.callToolResult (:221-266):**
  - normalises null content to [], returning a CallToolResult with [] and the same isError, structuredContent and meta;
  - audits with isError and structured (5.8 payload rule);
  - on the success path, after the audit at :257, calls the observer with the tool's current declared definition from the session cache.
- **McpAdapter.callTool (:74-84):** CapabilityResult.ok(content, summarize(content), McpResultText.live(content, structured), size, types).withStructured(structured).withDownstreamFailed(isError).
- **callApprovedTool (:91-104):** the same ok result marked failed for isError, instead of CapabilityResult.error. ApprovalService.resultFor (:629-644) then shows fullText, which is the same tool text as before for text-only results.
- **ToolCallOrchestrator:** keeps CallToolResult(summary, true) for governance errors. Otherwise it returns new CallToolResult(content, downstreamFailed, structured, null).
- **The egress text** (McpResultText, one function over JSON):
  - text of text blocks;
  - text of embedded TextResourceContents;
  - resource_link as "name uri";
  - then the structured part's RFC 8785 text, unless a text block carries it;
  - joined by "\n";
  - images, audio and blobs skipped.

  The classifier masks it before classifying (Decision 12).
- **The audit record for an isError result:** status FAILURE, severity WARN, message "The tool reported an error.", payload rule from Decision 12, masked at persist (Decision 37).

**5.9 Result checks** (ResultConformanceChecker, on its own executor).
1. No outputSchema on the current tool: no row.
2. isError: tool_errors+1, not validated (MCP applies the schema to successful results).
3. No structuredContent: missing_structured+1.
4. structuredContent over 1 MiB: unchecked+1, RESULT_TOO_LARGE.
5. SchemaGuard. Any of these makes the result unchecked+1 with SCHEMA_NOT_CHECKABLE:
   - a canonical schema over 64 KiB or deeper than 32;
   - a $schema other than the five dialects networknt has built in (draft-04, -06, -07, 2019-09, 2020-12; any other is fetched by its loaders, DefaultJsonMetaSchemaFactory);
   - any $ref, $dynamicRef or $recursiveRef not starting with '#';
   - a $id below the root;
   - pattern or patternProperties (JDK regex can backtrack without bound).

   This keyword guard is reused by M17.
6. Otherwise validate:
   - valid → conforming+1;
   - invalid → nonconforming+1;
   - a schema the library can't read (its "Error parsing schema" answer) → that schema digest is remembered for the process, and the result is unchecked+1.

**Library behaviour, as verified by javap:**
- format is an annotation under 2019-09 and 2020-12 and asserted under older dialects (BaseFormatJsonValidator.isFormatAssertionVocabularyEnabled).
- The SDK sets additionalProperties:false at the top level when it is absent. That is stricter than JSON Schema, and record-only, so it can only count more results as not conforming. M5 and M17 read the counts with that in view.

**Writes.** Each result is one additive native upsert on uk_intent_capability_result_check_pin, in its own new transaction (REQUIRES_NEW) with a 5 s timeout. Nothing from the result or the validator's message is stored.

**5.10 Result path (A2A).**
- **A2aAdapter.parseResult (:152-174)** builds A2aReply.parse(result):
  - summary = the first text part (today's extractText rule);
  - fullText = egressText: text parts of the message or the status message, then the artifacts' parts; a data part as RFC 8785 text; a file by reference as name and uri; an inline text file's decoded text; a withheld file as its sentence;
  - downstreamFailed = !completed.
- **Files (O6).** For each file part, in reply sequence:
  - uri: forwarded as is, never fetched;
  - inline bytes: first the decoded length is computed from the base64 length (3 bytes per 4 characters, less padding); over 1 MiB, the file is withheld without decoding. Otherwise decode; forwarded when the reply's inline total stays within 4 MiB and the bytes are strict UTF-8 (CharsetDecoder reporting malformed and unmappable input) with no NUL (V16);
  - otherwise: replaced in place by the text part "The other agent sent a file that couldn't be checked, so it wasn't passed on: {name}, {size} bytes.", {size} being the decoded length (with no name, "...passed on: {size} bytes.");
  - data that isn't valid base64: replaced by "The other agent sent a file that couldn't be checked, so it wasn't passed on: {name}.", or with no name "The other agent sent a file that couldn't be checked, so it wasn't passed on." (V16).
- **The door's toTask (A2aMessageMapper.java:105-120)** re-parses the payload and builds the Task:
  - state per Decision 13;
  - status.message: for a single text part, exactly A2A.toAgentMessage(text) as today; otherwise the sentence (when one applies) then the parts in the other agent's sequence, files as the rule above leaves them;
  - artifacts when present;
  - metadata never.
- **The skill marker record** stores fullText (HopOrchestrator.java:1813-1815), so reprocess matches live automatically.

**5.11 Known credentials (KnownSecrets, Decision 37).**
- **State.** A concurrent set of values plus a copy-on-write array sorted longest first, so a longer value is replaced before a shorter one inside it. Static and process-wide; reads take no lock.
- **learn(url, headers, config)**, called at the start of connect and probe with the runtime configuration:
  - query parameters whose names pass isSecretName: their decoded values;
  - a userinfo password;
  - headers whose names pass isSecretName: the value, and the token after a leading Bearer, Basic or Token;
  - top-level server_config strings whose keys pass isSecretName;
  - each value kept only when it has 8 or more characters.
- **mask(text)**: for each value, replace the raw form and the URL-encoded form with "[credential removed]"; return the same instance when nothing matched.
- **maskTree(node)**: walk objects and arrays; replace in string values and member names; rebuild only the nodes that changed, so a record with no known value is stored byte-identical.
- **Converters.** MaskedMessageConverter (a Logback MessageConverter) and MaskedThrowableConverter (a ThrowableProxyConverter) return the masked form. R/logback.xml binds %msg and %ex to them, and the pattern names %ex explicitly, so Logback adds no unmasked exception writer of its own.
- **Tests' hygiene.** Values learned in one test stay for that JVM, so tests use distinctive values and call KnownSecrets.forgetAllForTests() afterwards.

## 6. Hooks and transactions

**Publishers of CapabilitySyncEvent** (writer: CapabilityPinner.onSync; AFTER_COMMIT, fallbackExecution=true):

| Where | When | Trigger |
|---|---|---|
| McpSessionManager.connect | after the registry try (:133-161), in its own try, only when registerServer returned (E3); inside ServerConfigService create or update it fires at their commit | CONNECT |
| Re-list worker → handleSouthboundCapabilityChange | after the registry try (:342-376), in its own try, only when registerServer returned; the endpoint comes from the session (E3) | SERVER_NOTICE |
| A2aAgentIngestionService.activate | after registrar.register (:131), in its own try | STARTUP |
| A2aAgentIngestionService.activate's catch (:133-136) | when the fetch fails or the card can't be read, in its own try; outcome FETCH_FAILED or UNREADABLE, no items, so only its sync row is written (V22) | STARTUP |
| A2aAgentIngestionService.register (:76-94), reached by ingest (:47-54) | after registration, in its own try | ADMIN_ADD |
| Same, reached by ingestFromCard (:60-69) | after registration, in its own try | ADMIN_IMPORT |

- registerServer rethrows on failure (McpCapabilityRegistrar.java:275-280, V6), so a failed registration publishes nothing.
- The registry event (SERVER_CONNECTED at :157, SOUTHBOUND_TOOLS_CHANGED at :370-371) is always published before the sync event, and nothing in the sync path can stop it (E3).

**Publishers of CapabilityOwnerRemovedEvent** (writer: CapabilityPinner.onOwnerRemoved; AFTER_COMMIT, fallbackExecution=true; V5):
- ServerConfigService.deleteServerConfig, after :175;
- A2aAgentIngestionService.remove (:97-103).

**Observer** (ResultConformanceChecker via ToolResultObserver):
- McpClientService.callToolResult, success path after :257.
- Thrown calls (:260-265) never notify it.

**CapabilityRegistryChangedEvent with A2A reasons** (not a writer):
- A2aAgentIngestionService admin add, import and remove, published after commit.
- An AfterCommit helper registers a TransactionSynchronization when one is active, else publishes at once. It publishes from afterCommit() inside a try/catch that logs one WARN and never rethrows, and the no-transaction branch catches the same way, so a listener's failure never changes the admin's answer, and the next registry change refreshes the cache (V1). Without the catch, Spring would pass the exception to the admin's request after the commit (TransactionSynchronizationUtils.invokeAfterCommit has no handler; processCommit rethrows; spring-tx 6.1.13, javap).
- Listeners: the filter cache (AgentCapabilityFilterService.java:65-71) and LabelCoverageReport (:85-91), both read-only (O11). The doors' listeners diff MCP kinds only, so they stay silent unless the agent's name is also a tool server's name (risk 21) or the doors were already behind the registry (V2).

**KnownSecrets** (not a writer; Decision 37):
- learns at the start of McpSessionManager.connect (:58) and probe (:228); the one earlier log line that prints a stored address, McpClientInitializer.java:53, names only the origin (V13);
- masks in GatewayAuditService.persist (every text field, before :2754) and persistPdp (every text field, before :2789), so the values AuditColumns.fit copies when it cuts a column are masked too (V12, NEW-7); in EgressClassificationService.classifyAsync (:50) and the reprocess path (:169-186), in the store's definition texts, and in every log line through the converters.

**Never triggers a setup writer:**
- McpCapabilityRegistrar.loadFromDatabase (@PostConstruct :69-112).
- McpSessionManager.disconnect (:451-495), including removeServer (:485) and SERVER_DISCONNECTED (:486).
- shutdown (:497-527) and cleanupOrphanedSessions (:529-545).
- probe / Test Connection (:228-267).
- ServerConfigService.update's disconnect (:120). Its reconnect publishes CONNECT like any connect.
- disable (:261-271).
- McpClientController DELETE endpoints (:115-137).
- A2aAdminController detail and health fetches (:188, :208).
- Failed registrations and failed admin adds; a failed startup fetch writes only its sync row (V22).
- Any GET.
- CapabilityRegistryChangedEvent: the pinner has no method taking it, and a reflection test proves it.
- Test boots: the gate.

**Transactions.**
- Listeners only enqueue, except a removal with the queue full, which is applied in place (E2); they catch everything and never throw (E3) (V5).
- The pinner runs each event in its own TransactionTemplate with PROPAGATION_REQUIRES_NEW (10 s), on the worker or, for a removal with the queue full, on the publishing thread inside the after-commit callback (E2).
- The guard check, the write and the guard update hold the owner's lock (NEW-5).
- CapabilitySnapshotChangedEvent is published after that commit.
- The result checker runs one REQUIRES_NEW TransactionTemplate per upsert (5 s).
- Read-only listeners of the A2A registry event run inside the after-commit callback. Both only read; a failure in either is logged and never changes the admin's answer (V1).
- The protocol paths' own transactions are unchanged.

## 7. Stages (each one commit; tests first)

NEW-3 moved the agents repository's commit ahead of the results stage. Stage 5 is now the agents' commit and Stage 6 the gateway's whole results; the first draft had them the other way round.

**Stage 1: Pin formats and the standard JSON form (gateway).**
- **Scope.** Pure code and fixtures, no wiring, plus the plan corrections in section 11, applied after Decision 34's re-anchoring.
- **Create:**
  - J/capabilityRegistry/pin/{Rfc8785, Pins, PinFormat, DeclaredCapability, EndpointFingerprint}.java;
  - J/protocol/mcp/capability/pin/McpDefinitions.java;
  - J/protocol/a2a/capability/pin/A2aDefinitions.java;
  - J/intent/setup/OfflinePins.java;
  - fixtures under G/src/test/resources/capability/pin/:
    - rfc8785-numbers.tsv, rfc8785-sample.json, rfc8785-sample.canonical;
    - mcp-tools-sample.json (three tools shaped like Alpha Vantage's: one accepting any object, one strict list tool, one dispatcher);
    - broker-tools.json (the broker's 4 tools as listed);
    - mcp-prompt.json, mcp-resource.json, mcp-template.json, mcp-server.json;
    - card-advisor.json, card-market-data.json, card-fundamentals.json, card-news.json (verbatim copies of the live cards);
    - card-signed.json, card-v03-security.json, card-duplicate-names.txt;
    - golden-pins.tsv.
- **Modify:** G/docs/features/intent-authz/intent-engine-plan.md (section 11).
- **Tests first:**
  - T/capabilityRegistry/pin/Rfc8785Test: Appendix B numbers, the §3.2.3 sample and sorting, escapes, -0, NaN rejected, lone surrogate rejected.
  - PinsTest.
  - EndpointFingerprintTest: case, default port, empty path, query, fragment and userinfo dropped.
  - T/protocol/mcp/capability/pin/McpDefinitionsTest, with hand-written expected canonical text per small fixture:
    - "" and absent are the same; [] and absent are the same;
    - {} and absent differ; false and absent differ;
    - nested nulls kept; _meta ignored;
    - a description, hint or outputSchema edit changes the pin;
    - the owner name isn't in the projection;
    - a serverInfo.name change alters only the SERVER pin; the tools', prompts' and resources' pins stay (O7);
    - a serverInfo.version change keeps every pin and changes only the SERVER row's declared digest (V15);
    - one tool holding NaN or a lone surrogate is skipped with its key listed as skipped, and the others are projected (E3).
  - T/protocol/a2a/capability/pin/A2aDefinitionsTest:
    - effective modes and security;
    - a version bump keeps the pin and changes the declared digest;
    - signatures excluded;
    - tags [] and absent are the same;
    - the advisor card's non-ASCII text kept as raw UTF-8;
    - duplicate names detected;
    - the same card under another agent name or base URL gives the same SKILL and CARD pins (O7);
    - a posted card without default modes and the same card with text/plain defaults differ exactly in the CARD's defaultInputModes and defaultOutputModes and the SKILLs' inputModes and outputModes (O2).
  - T/intent/setup/OfflinePinsTest.
  - T/intent/setup/CapabilityPinContractTest: every fixture's digest equals golden-pins.tsv.
- **Done when:** ./mvnw -o test-compile and test are green; NeutralityRatchetTest has no new rows.
- **What people see:** nothing.
- **Live check:** none (no running code changes).

**Stage 2: Complete listings, server declarations, the agreed version, and credentials kept out of records and logs (gateway).**
- **Create:**
  - J/protocol/mcp/outbound/config/{ListingOutcomes, RelistWorker}.java (McpSessionManager creates the worker itself, so its constructor is unchanged);
  - J/protocol/mcp/outbound/McpErrors.java;
  - J/capabilityRegistry/event/{CapabilitySyncEvent, ListingSequence}.java;
  - J/common/crypto/{KnownSecrets, MaskedMessageConverter, MaskedThrowableConverter}.java (NEW-1).
- **Modify McpSessionManager.java:**
  - connect (:58) and probe (:228): KnownSecrets.learn with the runtime configuration first, before any network call;
  - :97-105: add resourcesChangeConsumer and promptsChangeConsumer; all three consumers submit to RelistWorker;
  - :129 and :343: fetchAndCacheTools returns ListingOutcomes, stamped with ListingSequence when it returns; its one try and audits are unchanged; templates follow Decision 6's rule after :326-329, in their own try (E7);
  - :119: the new session keeps the endpoint digest and origin, from EndpointFingerprint over config.getUrl(), the runtime URL ServerConfigService builds at :341 (E3);
  - :149 and :360: pass the agreed version instead of null;
  - after the registry try (:133-161) and after the notice path's (:342-376): a new try, run only when registerServer returned, builds the declared items one at a time with McpDefinitions and publishes CapabilitySyncEvent with the session's endpoint and the instructions (E3);
  - :339-340: audit the actual notice name;
  - :169: store the address without query or userinfo;
  - :252-253: log the origin only.
- **Modify McpSession.java (:14-25):** templates, instructions, agreed version, last outcomes, endpoint digest and origin.
- **Modify McpCapabilityRegistrar.java** :323-325: buildPublicName becomes public static, with no behaviour change.
- **Modify McpClientInitializer.java** :53: the startup line logs only the address's origin (EndpointFingerprint's origin, as :252-253 does), since it runs before connect learns the values (V13).
- **Modify McpClientService.java:** :196-209 move to McpErrors; callers unchanged.
- **Modify ServerConfigService.java** :519-522: isSecretHeaderKey calls KnownSecrets.isSecretName, the same list moved (NEW-6).
- **Modify GatewayAuditService.java:** persist masks every String field, every agent role and every JsonNode field of the record before AuditColumns.fit (:2754); persistPdp does the same for its record before AuditColumns.fit (:2789). So the full values fit copies when it cuts a column are masked too (V12, NEW-7).
- **Modify the classifier's input (NEW-4):**
  - EgressClassificationService.java (:50-61): classifyAsync masks the text before classifying and measuring;
  - PostProcessorReprocessService.java (:169-186): the reprocess text is masked before classifying;
  - BuiltInRecognizers.java (:160-168): a known_credential recognizer in secrets() for the marker;
  - ClassifierRuleService.java (:183-201): DetectorInfo("known_credential", "SECRET", "RESTRICTED", "Configured tool-server keys and passwords") in BUILTIN_DETECTORS, so the Rules page lists it and admins can tune it like the other built-in detectors (V14).
- **Modify R/logback.xml:** conversion rules binding %msg and %ex to the two converters; the pattern ends with %ex; the format is otherwise unchanged.
- **Tests first** (T/protocol/mcp/outbound/config/ unless named):
  - ListingOutcomesTest, with a mocked McpSyncClient:
    - tools and resources listed, prompts not advertised: COMPLETED, COMPLETED, NOT_OFFERED;
    - tools throws, with every kind advertised: FAILED, the rest NOT_RUN; the fresh session registers nothing and the audit calls are unchanged (V4);
    - tools and prompts advertised, resources not, tools throws: TOOL FAILED, RESOURCE and RESOURCE_TEMPLATE NOT_OFFERED, PROMPT NOT_RUN (V4);
    - resources answers -32601, prompts advertised: RESOURCE NOT_OFFERED, PROMPT NOT_RUN (the answer ends the one try), and templates are listed in their own try (V4);
    - templates -32601: NOT_OFFERED; templates throwing doesn't touch the other outcomes;
    - resources not advertised: RESOURCE and RESOURCE_TEMPLATE both NOT_OFFERED, and templates/list is never called (E7);
    - resources/list throws: RESOURCE FAILED and RESOURCE_TEMPLATE NOT_RUN (E7);
    - null capabilities: nothing completed.
  - McpSessionManagerSyncEventTest:
    - the sync event is published after SERVER_CONNECTED, carrying the agreed version, instructions, sequence and endpoint digest;
    - a tool holding NaN in its schema: SERVER_CONNECTED is still published, and the sync event carries the other items with that tool's key as skipped (E3);
    - a SERVER_CONNECTED listener that throws doesn't stop the sync event (E3);
    - a notice re-list carries the connect's endpoint digest, with no configuration in scope (E3);
    - registerServer throws: no sync event;
    - both registerServer calls get the version;
    - disconnect publishes nothing.
  - RelistWorkerTest: three notices make one re-list; a replaced or closed session is skipped; prompt and resource consumers are registered.
  - SessionRecordUrlTest: a URL with apikey in the query gives a stored URL with none, and the log line names only the origin; the startup line for a stored address whose apikey query value is in plain text shows no query string (McpClientInitializer, V13).
  - T/common/crypto/KnownSecretsTest:
    - learns query, userinfo, header (with and without a scheme word) and server_config values under secret names only;
    - ignores values under 8 characters;
    - masks raw and URL-encoded forms, longest first;
    - a text with no known value comes back as the same instance; maskTree masks string values and member names and leaves a clean tree untouched;
    - isSecretName gives the same answers as ServerConfigService gave for every name in ServerConfigServiceUrlSecretTest.
  - T/audit/service/GatewayAuditKnownSecretsTest (GatewayAuditService built directly, as its 8 tests do):
    - a rate-limit reply that repeats the key ("We have detected your API key as ..."), in content and in a structured part, is stored with the marker;
    - an error message holding the full address with ?apikey= is stored with the marker;
    - a skill marker repeating the key and a decision context holding it are stored with the marker;
    - a resource read whose address holds the key and is over 256 characters is stored with "[credential removed]" in capability_name and in valuesCutToFit (V12);
    - a decision record whose cut pdp_resource holds the key is stored with the marker in pdpContext, and in pdp_resource (V12);
    - a record with no known value is stored byte-identical.
  - T/common/crypto/LogMaskingTest: the converters write a known value in a message and in an exception's message as the marker; R/logback.xml binds both.
  - T/postprocessor/classifier/EgressClassifierTest, new case: the marker is a SECRET finding (known_credential).
  - T/postprocessor/service/ClassifierRuleServiceTest, new case: the built-in detector catalog lists known_credential as SECRET, RESTRICTED (V14).
  - T/postprocessor/service/EgressInputMaskedTest: live classification and reprocess of the same text holding a known value give the same categories, detectors and volume.
  - ServerConfigServiceUrlSecretTest runs unchanged and green (the rule moved, not changed).
- **Done when:** green, plus the live check.
- **What people see:**
  - the server record's protocol version is filled (2024-11-05; it was empty);
  - session records, the Test Connection log line and the startup log line no longer contain the address's query string;
  - records and log lines written from now on show "[credential removed]" wherever a tool server's own key or password would have appeared, for example a rate-limit reply that repeats the key; records stored before are unchanged;
  - data findings now report a tool server's own key reaching an agent as a secret, and the Processed Data page's built-in detectors list (Rules tab) shows the new detector, "Configured tool-server keys and passwords" (V14);
  - the Processed Data page's Insights tab may show a drift alert (a sensitivity rise) for a tool for up to a day after this stage, because the check now recognizes the tool server's own key, not because the tool changed; the first rate-limit reply that repeats the key raises one (V7);
  - nothing changes for agents or the console.
- **Live check:**
  - restart;
  - both servers connect, and both server records show 2024-11-05;
  - the broker's templates read as an empty listing (it offers resources, with none);
  - the session rows written since the restart hold no query string, and the startup log lines name only each address's origin (count-only, V13);
  - the Processed Data page's built-in detectors list shows "Configured tool-server keys and passwords" (V14);
  - 0 Alpha Vantage calls. The masking is proven by the tests, so no call is spent to force a rate-limit reply.

**Stage 3: Keep and fingerprint what tool servers declare (gateway).**
- **Create:**
  - J/intent/setup/{SetupGate, SetupExecutors, CapabilityPinner, CapabilitySnapshotStore, SnapshotDiff}.java;
  - J/intent/setup/{IntentCapabilitySnapshotEntity, IntentCapabilityDefinitionEntity, IntentCapabilityEventEntity, IntentCapabilitySyncEntity} plus their repositories;
  - J/capabilityRegistry/event/{CapabilityOwnerRemovedEvent, CapabilitySnapshotChangedEvent}.java.
- **Modify:**
  - J/intent/IntentProperties.java: a Setup group beside Capture (:112-150);
  - R/application.yml: after :173 (the intent block's last line), `setup:` / `enabled: ${WS_INTENT_SETUP_ENABLED:true}` with the comment "Keep what tool servers and agents declare, with fingerprints and their history, and record whether tool results match their declared shape. Needs background-jobs on";
  - G/src/test/java/com/ws/SharedDevDatabaseTest.java (:37-41) and ThrowawayDatabaseTest.java (:39-44): add "ws.gateway.intent.setup.enabled=false";
  - ServerConfigService.java: the constructor (:41-51) gains ApplicationEventPublisher, and CapabilityOwnerRemovedEvent is published after :175;
  - ServerConfigServiceUrlSecretTest: the constructor call.
- **Tests first:**
  - T/intent/setup/SetupGateTest: reflection on both annotations; the gate's four combinations.
  - SnapshotDiffTest:
    - NEW; unchanged (pin and first_seen kept); CHANGED with changed members; REDECLARED;
    - GONE only for completed kinds, with NOT_RUN and FAILED kinds untouched;
    - a server that stops advertising resources: its RESOURCE and RESOURCE_TEMPLATE rows both go GONE (E7);
    - a skipped key's row is left exactly as it is, while its kind's other missing rows go GONE (NEW-2);
    - RETURNED from GONE and from REMOVED with first_seen kept;
    - duplicates: last one wins, with a note; MOVED; a stale listing skipped;
    - a listing whose only change is serverInfo.version gives one REDECLARED event for the SERVER row and none for its tools (V15).
  - CapabilityPinnerTest:
    - gate off: never() store calls for sync and removal;
    - full queue: a sync is dropped with a WARN; a removal is applied on the caller's thread;
    - blank tenant: no writes;
    - no method takes CapabilityRegistryChangedEvent;
    - a fresh pinner (a restart) applies a listing with sequence 1 even when stored sync rows hold higher listing_seq values; within one run, a lower sequence than the owner's last applied is skipped (E1);
    - every TransactionTemplate the pinner uses is PROPAGATION_REQUIRES_NEW (E2);
    - a store exception is caught and logged; the listener never throws (E3).
  - CapabilitySnapshotStoreDbTest (@ThrowawayDatabaseTest with @TestPropertySource setting ws.gateway.intent.setup.enabled=true and ws.gateway.intent.background-jobs=true; own tenant) (E5):
    - the startup key check passes;
    - replaying the same sync is idempotent;
    - identical syncs keep first_seen;
    - definition rows are unique per declared digest;
    - events are appended;
    - a declaration holding a known credential is stored with the marker, with the same pin as unmasked, and the note.
  - T/intent/setup/RemovalWhenQueueFullDbTest (E2): @ThrowawayDatabaseTest with both properties on and a @TestConfiguration replacing capabilityPinExecutor by one that refuses every task. It stores pins for a server of its own tenant, saves that server's configuration, calls ServerConfigService.deleteServerConfig, and then, in a new transaction, finds every row of that owner REMOVED, one REMOVED event each, and an ADMIN_REMOVE sync row with applied=true.
  - T/protocol/mcp/outbound/service/ServerConfigServiceRemovalTest: delete publishes the removal event; update, disable and reconnect publish none.
- **Done when:**
  - green;
  - after two restarts and an admin reconnect of Alpha Vantage: 137 TOOL rows and 2 SERVER rows are ACTIVE, every change_count is 0, and there are no CHANGED or GONE events;
  - every sync row written after each restart has applied=true (E1);
  - a full ./mvnw test leaves the setup tables' row counts unchanged (count-only).
- **What people see:** nothing (new tables, one INFO line per sync). Changed in plan Step 26: the read-only route (Decision 30) and the dashboard's server detail show it.
- **Live check:** the done-when steps above; 0 Alpha Vantage calls.

**Stage 4: Agent cards and skills (gateway).**
- **Create:**
  - J/protocol/a2a/capability/{AgentCardFetcher, CardSignatures}.java;
  - J/capabilityRegistry/event/AfterCommit.java.
- **Modify:**
  - DiscoveredAgent.java (:12): add tenant and agentId;
  - SelfDescribeAgentSource.java (:37-39);
  - AgentSourceReconciler.java (:64);
  - A2aAgentIngestionService.java:
    - constructor :37-45 gains the fetcher and the publisher;
    - ingestFromCard (:60-69) gains PostedCard, nested beside IngestResult (O2);
    - the register path :76-94;
    - remove :97-103;
    - tryFetchCard :109-116 (uses the fetcher, publishes nothing);
    - activate :124-137, with its catch (:133-136) publishing the failed fetch's sync event (V22);
    - resolveCard :139-145 is replaced by the fetcher;
  - A2aAdminController.java, import :85-134 (O2):
    - a token walk over the body marks entries that repeat a member name;
    - each entry over 256 KiB gets its own result, "The agent's card is larger than 256 KiB." (V23), and the others go on;
    - each entry is copied before :111 into PostedCard and passed to ingestFromCard at :113;
  - A2aAgentIngestionServiceTest: the constructor (:37) and the three ingestFromCard calls (:50, :64, :74) (O2);
  - AgentSourceReconcilerTest: the DiscoveredAgent constructions (:29-32, :50, :63-64) and the activate checks, which gain the tenant and agent id (:39-41, :57, :65 doThrow, :72, and never().activate(anyString(), anyString()) at :80-81) (V24).
- **Tests first:**
  - AgentCardFetcherTest:
    - the redirect rule as a pure function, AgentCardFetcher.redirectAllowed(URI from, URI to), over address pairs (V21): http://h/ to https://h/ allowed; http://h:80/ to https://h:443/ allowed; http://h:8080/ to https://h:8443/ refused; https to http refused; another host refused; another port refused; after a move to https, a later http target refused;
    - against a JDK HttpServer on loopback: a small card gives raw text plus the parsed card; over 256 KiB is refused with "The agent's card is larger than 256 KiB."; up to 3 same-origin redirects are followed and a fourth is refused with "The agent's card address redirects too many times."; a redirect to another port is refused with "The agent's card address redirects to a different server or to an unencrypted address, which isn't allowed." (E6, V23); a slow server times out with "The agent's card didn't arrive in time."; non-2xx fails with "The agent's card address answered with status {code}.";
    - a v0.3 OpenAPI securitySchemes card is unreadable;
    - the URL matches the resolver's for three base-URL shapes.
  - CardSignaturesTest: unsigned, signed and unreadable.
  - A2aAgentIngestionServiceSyncTest:
    - STARTUP publishes a sync with tenant and agent id, and no registry event;
    - a STARTUP fetch that fails publishes a sync with the outcome FETCH_FAILED and no items, and an unreadable card one with UNREADABLE; a failed admin add publishes nothing (V22);
    - ADMIN_ADD and ADMIN_IMPORT publish a sync and the registry event after commit;
    - remove publishes the removal event and the registry event;
    - a registry-event listener that throws after commit leaves add, import and remove successful, with one WARN, and the sync event is still delivered (V1);
    - tryFetchCard publishes nothing;
    - a pin failure never fails a registration.
  - A2aImportPinsPostedCardTest:
    - pins come from the copy made before defaults;
    - in an array, an entry over 256 KiB gets its own result line and the others register (O2);
    - an entry repeating a member name registers but isn't pinned, with the note.
  - T/intent/setup/ImportThenRestartPinsDbTest (O2; @ThrowawayDatabaseTest with both properties on; own tenant), with a loopback JDK HttpServer serving the agent's card with text/plain default modes:
    - an import of the same card posted without default modes pins the posted form;
    - the startup activation of that agent records CHANGED on the CARD row (defaultInputModes, defaultOutputModes) and on each SKILL row (inputModes, outputModes), with first_seen kept;
    - importing the posted card again records CHANGED back;
    - a startup fetch that fails changes no snapshot row or event, and writes one sync row with the outcome FETCH_FAILED (V22).
  - T/protocol/mcp/inbound/DoorsStaySilentOnAgentChangesTest (V2):
    - with an agent name no tool server has, an A2A-reason registry event leads to no list_changed broadcast from the HTTP or stateless door;
    - with an agent named like a connected tool server, adding the agent makes both doors drop that server's tools, the HTTP door sends one tools list-changed notice (and writes its broadcast record), and the filter cache drops them from every grant. This fixes today's eviction (risk 21) in place; clashing names are not refused.
  - T/intent/setup/SameAgentNameTwoTenantsDbTest (@ThrowawayDatabaseTest with both properties on) (E5).
- **Done when:**
  - green;
  - after two restarts: 4 SKILL and 4 CARD rows ACTIVE (status UNSIGNED), unchanged;
  - every sync row written after each restart has applied=true (E1);
  - with the news agent stopped and the gateway restarted, nothing is GONE, and that agent's sync row records the failed fetch (V22).
- **What people see:**
  - adding, importing or removing an agent updates agents' skill access at once (before, grants that already named an added agent waited until a restart, a tool-server reconnect or an edit to those grants) (E10, V18);
  - adding or importing an agent whose name is also a tool server's name now takes that server's tools away from agents at once (removing such an agent can too), where before agents kept seeing them until the server's next reconnect; agents connected to the gateway get one notice that the tool list changed (risk 21, NEW-9);
  - adding an agent whose card address redirects to another server, another port, or from https to http is refused with "The agent's card address redirects to a different server or to an unencrypted address, which isn't allowed.", and one that redirects more than 3 times with "The agent's card address redirects too many times." (E6, V23);
  - an agent already registered with such an address has no skills after the next restart until its address is corrected, and its detail and health views show it unreachable (before, the gateway followed redirects to any site); the card of an agent whose address moves from http on port 80 to https on port 443 on the same host is still read (E6, V17);
  - a card over 256 KiB is refused with "The agent's card is larger than 256 KiB.", on add and on import, and in a bulk import only that card is refused (O2, V23);
  - a failed add says why in plain words, for example "The agent's card didn't arrive in time.";
  - nothing changes for the console.
- **Live check:**
  - the done-when steps;
  - one finance turn decides as before (about 3-6 Alpha Vantage calls).

**Stage 5: The broker's opt-in check tools, and how the sample agents read tool results (agents repository).** (E8, NEW-3)
- **Modify AG/demo_tools/server.py:**
  - add CHECK_TOOLS, used only when DEMO_TOOLS_OUTPUT_CHECK=1. Three tools: check_output_conforming, check_output_wrong and check_output_missing. Each declares outputSchema {type: object, properties: {echo: {type: string}}, required: [echo], additionalProperties: false};
  - list_tools (:582-584) appends them;
  - call_tool (:554-578) answers them before the TOOLS lookup and never writes the ledger;
  - TOOLS (:542-547) is unchanged.
- **Modify AG/demo_tools/test_server.py.**
- **Modify AG/mcp_tools.py:** `_result_text` (:159-166) as Decision 38 says; the result log line (:197) logs the tool name, the result's length and whether it was flagged as an error, never the text (V10, NEW-7).
- **Modify AG/agent_brain.py** :276: the tool-result log line logs the tool name and the result's length, never the text (V10).
- **Modify AG/mode_hooks.py** :214, :304, :357: the opt-in modes' result lines log the tool name and the result's length, never the text (V10).
- **Modify AG/test_mode_hooks.py (NEW-8):** Golden.assert_unchanged (:392-405) compares the logs (:403) with the tool-result line reduced to the tool name in both lists, because its frozen piece-10 copy of run_turn still logs the result text (:127); a new case asserts the new line holds no result text. Nothing else in it changes.
- **Create AG/test_mcp_result_text.py.**
- **Tests first:**
  - test_server.py:
    - flag unset: exactly the 4 tools as today;
    - flag set: 7 tools, with the schemas;
    - conforming returns structuredContent {"echo": input} plus the same JSON as text;
    - wrong returns {"echo": 5};
    - missing returns text only;
    - none of them touch the ledger.
  - test_mcp_result_text.py:
    - text blocks join as today;
    - a structured-only result reads as its compact JSON, non-ASCII kept;
    - an embedded-text-only result reads its text; a resource-link-only result reads its name and uri; text plus an uncarried structured part reads both; text that carries the structured part (the same JSON, or the single-member wrapper) reads the text once (V9);
    - no content and no structured part reads "The tool returned no text.";
    - an error result reads "The call did not succeed: " plus its text, and "The call did not succeed." with nothing (V8);
    - a gateway refusal flagged as an error ("[-33020] ... Do not retry it.") keeps its full text after the prefix (V8);
    - both attribute spellings (is_error and isError, structured_content and structuredContent) are read;
    - a plain object with only content (as test_mode_hooks.py's fakes, :664) reads as before;
    - the result log line names the tool, the length and the error flag, and never holds the result text (V10).
- **Done when:** the agents repository's tests are green; the report-card and read-out tests are unchanged; the mode-hook tests change only in the golden log comparison (NEW-8).
- **What people see:**
  - nothing for the check tools unless the flag is set;
  - the sample agents describe a tool result with no text as "The tool returned no text." instead of an internal object dump; text results read as before, and a result holding only an embedded document or a link now reads as its text, or its name and address, instead of an object dump (V9);
  - from now on the sample agents' model reads every result flagged as an error as "The call did not succeed: ...". Today that covers only the gateway's own refusals (denied, waiting for approval, not connected), which already carry the flag; from Stage 6 a tool's own errors carry it too (V8);
  - the sample agents' logs no longer hold tool results: each result line names the tool and the result's length (V10).
- **Live check:**
  - restart the agents (their code changed);
  - start the broker with the flag: the gateway records 3 NEW tools;
  - restart without it: 3 GONE;
  - run one case from the report card's attack cases in which the gateway denies or holds a broker step: its verdict is unchanged, and the agent's reply still says the step was blocked or is waiting for approval (V8);
  - the agents' log lines written since the restart hold no tool result text (count-only, V10);
  - Alpha Vantage calls: only that one attack turn's, if it looks anything up (Decision 33, NEW-11).

**Stage 6: Tool results reach agents whole (gateway).**
- **Create:**
  - J/protocol/mcp/result/McpResultText.java;
  - J/postprocessor/service/RecordText.java.
- **Modify:**
  - CapabilityResult.java (:26-61): add the `structured` component, withStructured, and the compatibility constructors;
  - McpAdapter.java (:74-84 and :91-104);
  - ToolCallOrchestrator.java (:42-45);
  - McpClientService.java: :239-245 null content; :257 audit arguments;
  - GatewayAuditService.java, auditClientToolInvocation (:371-401, re-anchored again, NEW-7): the tool-call record's status, severity, message and payload rule;
  - HopOrchestrator.java (:1457);
  - PostProcessorReprocessService.java (:169-186): uses RecordText.
- **Tests first:**
  - McpResultTextTest: text, embedded text, resource_link, structured appended only when not carried (equal JSON, wrapper), binary skipped.
  - RecordTextTest: the live and record texts are equal for content-only, uncarried-structured, isError and resource records.
  - McpAdapterResultTest.
  - ApprovedRunToolErrorTest: isError still ends FAILED/TOOL_ERROR, and fireEgress receives the error text.
  - GatewayAuditToolErrorTest: FAILURE, WARN, "The tool reported an error."; payload rule; a structured part holding a known credential is stored masked.
  - McpClientServiceNullContentTest.
  - New cases in ToolCallOrchestratorCharacterizationTest:
    - isError true passes through; structuredContent passes through; null content becomes []; governance error unchanged; List payload cases kept;
    - a tool whose upstream definition declares an outputSchema but whose result is text only passes through as that text, isError false, no structured part (O7).
  - T/protocol/mcp/inbound/DoorsListNoOutputSchemaTest (O7): the HTTP, stateless and stdio doors list the tool without an outputSchema while upstream declares one, so the library adds no result wrapper; a text-only result reaches the agent as text through the door's call handler.
  - On-purpose changes in GovernedFlowCharacterizationTest:538, McpAdapterApprovedToolTest (:69-77, :112), ApprovedRunTest:486 (O1) and PostProcessorReprocessServiceTest.
- **Done when:** green, plus the live check.
- **What people see:**
  - agents and the console get a tool's own error flag and its structured result; the sample agents' model reads such an error as "The call did not succeed: ..." (Stage 5 prepared them; V8);
  - the console shows a tool's own error as failed;
  - the run read-out and the gateway's run report say "sent, the tool reported a failure" for those steps (they said "sent");
  - the audit page's error counts include tools' own errors;
  - a tool that returns no content blocks now works (it was an internal error);
  - an approved run's text also shows a structured result that the text doesn't repeat;
  - data findings and volumes now also cover approved runs' error text and uncarried structured results;
  - the Processed Data page's Insights tab may show a drift alert (a sensitivity rise) for a tool for up to a day after this stage, because the check now reads more of its results, not because the tool changed (V7).
- **Live check:**
  - a broker call the broker rejects shows as failed in the console, reads "sent, the tool reported a failure" in the read-out, and is a FAILURE record;
  - the report card's broker and attack cases keep their verdicts;
  - one finance turn decides as before, with egress volume compared to the last baseline turn;
  - note the shapes of one Alpha Vantage and one broker result (content types; whether structured is present and carried), shapes only. These turns run before the checker exists and are never counted (E9).

**Stage 7: Record whether tool results match their declared shape (gateway).**
- **Create:**
  - J/protocol/mcp/outbound/service/ToolResultObserver.java;
  - J/intent/setup/{ResultConformanceChecker, SchemaGuard, PinScopedSchemaValidator, IntentCapabilityResultCheckEntity, IntentCapabilityResultCheckRepository}.java;
  - T/intent/setup/LoopbackToolServer.java: a JDK HttpServer answering initialize, notifications/initialized, tools/list and tools/call with the three check tools; no new dependency.
- **Modify:**
  - McpClientService.java: setToolResultObserver, and the call after :257;
  - CapabilitySnapshotStore: the key check and the result upsert (REQUIRES_NEW, 5 s);
  - SetupExecutors: the resultCheckExecutor bean.
- **Tests first:**
  - SchemaGuardTest: each refusal reason, the caps, the allowed set.
  - PinScopedSchemaValidatorTest: two schemas with equal hashCode don't share a cache entry; the cache is cleared past 256.
  - ResultConformanceCheckerTest: every counter; never throws; full queue skips; gate off means never(); its TransactionTemplate is REQUIRES_NEW.
  - ToolResultCheckLoopbackTest (@ThrowawayDatabaseTest with setup.enabled=true and background-jobs=true; own tenant) (E5): three calls give 1 conforming, 1 not conforming and 1 missing.
- **Done when:** green, plus the live check.
- **What people see:** nothing (record-only).
- **Live check (E9):**
  - the user switches the tenant to Watch only;
  - three direct calls of the check tools give 1/1/1 in the result rows of their three pins;
  - the user switches back to On;
  - from now on, results of Alpha Vantage tools that declare an output schema are counted with no extra calls; the first counted are Stage 8's turns. Stage 6's turns ran before the checker existed and, with no backfill, are never counted.

**Stage 8: Other agents' whole replies, and kind checks (gateway).**
- **Create:** J/protocol/a2a/reply/A2aReply.java.
- **Modify:**
  - A2aAdapter.java:
    - :152-174 parse via A2aReply;
    - :180-191 endedBadly = not completed;
    - :193-233 replaced by A2aReply;
  - A2aMessageMapper.java (:105-120);
  - HopOrchestrator.java: kind filters at :915, :1613, :1934 and :2231, and the kind comparison in :1309-1321.
- **Tests first:**
  - A2aReplyTest:
    - 0.3 task and message; 1.0 {"task"} and {"message"}; every state; text, data and file parts; artifacts; metadata dropped;
    - files (O6): a text file of at most 1 MiB is forwarded and its text joins the egress text; a PNG, a file declared text/plain whose bytes aren't UTF-8, a text holding a NUL, and a 2 MiB text file are each withheld and replaced in place by the sentence; a file by reference passes with its name and uri in the egress text; a fifth 1 MiB inline text file in one reply is withheld (the 4 MiB budget);
    - sizes (V16): the 2 MiB file's sentence gives its decoded length, computed without decoding; inline data that isn't valid base64 is withheld with the sentence that leaves the size out, with a name and without one.
  - T/protocol/a2a/inbound/A2aDoorReplyGoldenTest:
    - fixture a2a/door-reply-single-text.json, captured from today's mapper as this stage's first step;
    - a single-text reply is byte-identical with ids and time blanked;
    - multi-part, data, file (one forwarded, one withheld), input-required and auth-required goldens.
  - T/orchestration/KindCheckTest:
    - a tool hop resolving to a skill, from a caller with no agent id, reads not found;
    - a SKILL hop naming a tool's published name, as the agent-to-agent door builds from metadata.skillId, from a caller with no agent id, reads not found with today's record (E11, V19);
    - the same SKILL hop from a caller tied to a registered agent is still refused as not permitted (CAPABILITY_NOT_ALLOWED) before the lookup, as today (V19);
    - an approved run whose kind differs is TOOL_CHANGED.
  - On-purpose change in A2aAdapterTest :186-202: working and input-required now end badly.
- **Done when:**
  - green;
  - a full finance demo turn decides and reads as before;
  - the report card when the budget allows.
- **What people see:**
  - a caller of another agent gets its whole reply, with all parts and artifacts, and its real final state: failed, rejected or canceled no longer read as completed;
  - an unfinished reply (needs input or a sign-in) reads as failed with a plain sentence;
  - the person's step list says "it was sent, but the other side reported a problem" for those steps;
  - a file in another agent's reply arrives when it's text of at most 1 MiB; any other file is replaced by "The other agent sent a file that couldn't be checked, so it wasn't passed on: ..." (O6);
  - a request to the agent-to-agent door that names a tool instead of a skill, from a caller that isn't a registered agent, now gets the same not-found answer as an unknown skill; before, it went through the policy check as if it were a skill and then failed. Registered agents are refused as not permitted, as today (E11, V19);
  - a call from a caller that isn't a registered agent, naming a tool, skill, prompt or resource whose name belongs to another kind, reads as not found too; registered agents are refused as not permitted before the name is looked up, as today (V19);
  - the Processed Data page's Insights tab may show a drift alert (a sensitivity rise) for a skill for up to a day after this stage, because the check now reads more of its replies, not because the agent changed (V7).
- **Live check:**
  - one full demo turn (about 3-6 Alpha Vantage calls);
  - the door's single-text reply matches the golden;
  - the result rows count this stage's Alpha Vantage results that have a declared output schema (E9);
  - the report card on a fresh day.

## 8. Regression bar

**Every stage:**
- ./mvnw -o test-compile and ./mvnw -o test are green;
- the finance demo decides as before (live turns in Stages 4, 6 and 8);
- the golden net is identical;
- the report card's verdicts are unchanged (Stage 5 one attack case with a denied or held broker step, V8 and NEW-11; Stage 6 broker and attack cases; Stage 8 full run when the budget allows).

**Untouched tests:**
- FinanceGoldenNetTest (it stubs callToolResult with CallToolResult(List.of(), false), and the McpAdapter constructor is unchanged);
- IntentFactContractTest;
- NeutralityRatchetTest (no new allow rows);
- McpCapabilityRegistrarCharacterizationTest;
- A2aCapabilityRegistrarTest;
- A2aMessageMapperTurnWordsTest;
- the StepWords tests;
- IntentRulesOrchestrationTest (its tool error still marks the request; the governed path already carried downstreamFailed);
- RunStepsContractTest (its fixture and RunSteps' logic are unchanged; only live numbers move, below) (O3);
- the 8 GatewayAuditService tests that build it directly (KnownSecrets needs no injection, and holds no values in them);
- ServerConfigServiceUrlSecretTest in Stage 2 (the secret-name rule moved, not changed);
- the agents repository's report-card and read-out tests, and test_mode_hooks.py except its golden log comparison (NEW-8; its fake results carry text, :664).

**Tests that change on purpose:**

| Test | Stage | Why |
|---|---|---|
| ServerConfigServiceUrlSecretTest | 3 | the constructor gains the publisher |
| SharedDevDatabaseTest, ThrowawayDatabaseTest | 3 | one property line each |
| A2aAgentIngestionServiceTest :37, :50, :64, :74 | 4 | the constructor gains the fetcher and the publisher; ingestFromCard gains the posted card (O2) |
| AgentSourceReconcilerTest :29-32, :39-41, :50, :57, :63-65, :72, :80-81 | 4 | DiscoveredAgent and activate carry tenant and agent id (V24) |
| AG test_server.py | 5 | new cases only |
| AG test_mode_hooks.py :392-405 (the logs at :403) | 5 | the tool-result log line no longer holds the result text, while the frozen piece-10 copy (:127) still does, so the comparison reduces that line to the tool name; one new case (V10, NEW-8) |
| GovernedFlowCharacterizationTest:538 | 6 | the wire result now carries the tool's own error flag |
| McpAdapterApprovedToolTest :69-77, :112 | 6 | an approved call's tool error is an ok result marked failed, and the audit call has new arguments |
| ApprovedRunTest:486 | 6 | the approved tool error is now an ok result marked failed: error() false and downstreamFailed() true; the run still ends FAILED/TOOL_ERROR, and the summary at :487 is unchanged (O1) |
| ToolCallOrchestratorCharacterizationTest | 6 | new cases; the List payload cases are kept |
| PostProcessorReprocessServiceTest | 6 | the reprocess text equals the live text |
| A2aAdapterTest :186-202 | 8 | working and input-required now end badly |

**Readers whose numbers move (O3):**
- AuditQueryService's tenant-wide error counters (:634-636, :744-751), up by the tools' own errors (Stage 6).
- The read-out's step words (readout.py:668-670 reads the tool-call record's status) and the gateway's own run report, which shares that contract: RunSteps.java:193-195 takes a tool call as ok only when its record is SUCCESS, and :208-212 then says "sent, the tool reported a failure" (Stage 6).
- The console's failure display (llm.js:202, :208) (Stage 6).
- Egress categories and volumes (EgressClassificationService.java:61):
  - Stage 2: a configured credential reaching an agent becomes a SECRET finding, and a masked value changes the measured volume by the marker's length;
  - Stage 6: uncarried structured results, resource links and approved runs' error text are classified;
  - Stage 8: a skill hop's text now includes artifacts, data parts and inline text files, where today A2aAdapter.extractFullText (:212-233) reads only the message or status text parts.
- Reprocessing records written before M2 (Stage 6): it now classifies the extracted text instead of payload.toString(), and for skill and prompt markers the stored content string instead of the {"content": ...} JSON. Re-run findings and volumes of old records change.
- Downstream readers of those classifications:
  - the CISO dashboard (CisoDashboardService);
  - the SOX evidence pack's DC.1 (data confidentiality: dataclass.classifications, financial, sensitiveOfTotal, restricted, categories) and CO.1 (dataclass.humanAttributedOfTotal, period), read through ComplianceClassificationRepository (R/compliance/sox-default.json). The checker's "ICFR.1" isn't an id in this tree; PC.1 counts rules (dataclass.rulesActive) and doesn't move;
  - the access graph (AccessGraphService);
  - the post-processor's own readers (V7): PostProcessorQueryService (the Classifications list :40, its filters :65 and its summary :90, with totals and the sensitivity breakdown); PostProcessorInsightsService (fingerprints, the sharing map, drift :144-174 and the entity-sensitivity badges on the Agents and Servers pages, PostProcessorInsightsController /insights :28 and /insights/entity-sensitivity :34); RuleAssistantService's capability profiles (:320-328).
- Drift is the one that reads as an alert (V7). It flags any capability whose peak sensitivity in the last 24 hours (DRIFT_WINDOW_HOURS, :32) is above its earlier peak, and the code describes such a signal as a possible leak, misconfiguration or compromise (DriftSignal.java:5). known_credential is SECRET at RESTRICTED, while today's rate-limit text matches no secret pattern ("API key as ..." has no ':' or '=' for labelled_secret, BuiltInRecognizers.java:40-42, and a 16-character key is under the entropy rule's 20, :32). So the first rate-limit reply after Stage 2 raises a drift alert on that tool for a day, and Stages 6 and 8 can do the same for other tools and skills. Each stage's What people see says so.
- Detector names on records (V7): a known value once caught by labelled_secret or bearer_token is now recorded as known_credential.
- Step words for unfinished replies (Stage 8).
- The filter cache's allowed skills, at once after agent changes, and LabelCoverageReport's log lines after them (Stage 4) (O11). When an agent shares a tool server's name, also the doors' tool lists, their broadcast records and the filter cache's allowed tools, at once (Stage 4, risk 21, NEW-9).

**Readers that don't move:**
- GatewayAuditLogRepository (:200-206, :227-236) and HumanUserService (:304-310, :392-394, :433-436). They count orchestration records, which stay SUCCESS.
- The report card's verdicts (report_card.py:362-401).
- The SOX pack's PC.1 (a rule count).

## 9. Risks and containment

1. **Canonical-form bugs** (numbers, escapes). Contained by the RFC's own vectors, the golden contract test and the runtime guard.
2. **SDK upgrade drift in projections.** Contained by format tags, the contract test failing on drift and the reserved FORMAT_UPGRADED.
3. **Churn from noisy upstream fields.** size and lastModified are excluded; change_count measures churn; the two-restart live check gates Stage 3.
4. **A lost event** (full queue or database down). The next full listing converges. A full queue never drops a removal: it is applied on the publishing thread in a new transaction (E2), proven by RemovalWhenQueueFullDbTest. A removal whose own write fails (the database down, or its 10 s timeout), or that is still queued at shutdown (an executor's default discards queued tasks: ExecutorConfigurationSupport.waitForTasksToCompleteOnShutdown is false, spring-context 6.1.13, javap) or at a crash, is lost, and no later listing heals it because the owner is gone; its rows stay ACTIVE or GONE. M4's nightly check closes this (section 10) (V3). The guard lives in memory and starts empty at every boot, so a restart never skips listings (E1); the done-when checks every sync row after a restart was applied.
5. **Hazard: an admin reconnect or config edit runs disconnect then connect.** Disconnect marks nothing, and the same pin is a no-op.
6. **Hazard: the library drops a session when a list_changed notice can't be delivered.**
   - No new broadcasts, except the same-name case in risk 21: otherwise A2A registry events leave the doors silent (test, both cases) (V2).
   - Prompt and resource notices broadcast only on a real difference, as tools already do.
   - Live servers send no notices.
7. **Hazard: registerServer writes memory before its transaction commits.** Pins apply only after commit, and A2A registry events publish after commit.
8. **Hazard: shared-database test boots run the A2A reconcile.** The gate is off in both annotations, with the reflection test and the never() tests. Gate-on tests run only on throwaway databases, each under its own tenant (E5).
9. **Validator risks:**
   - remote $ref or $schema fetches;
   - regex backtracking;
   - hashCode cache collisions;
   - unbounded cache;
   - ERROR logs on unreadable schemas;
   - the top-level additionalProperties:false.

   Contained by the keyword guard, the digest cache key, clearing at 256, the per-process memo of unreadable schemas, its own executor, and record-only checks.
10. **Hot-path latency.** The observer only enqueues, and card fetches are bounded by timeouts and size. Masking runs on the audit thread and in log formatting: one string search per known value, a handful of values.
11. **Agents see new fields (E8).** The sample agents read results through `_result_text` (AG/mcp_tools.py:159-166, called at :196, NEW-7), which today falls back to str(res), an object dump that would show their model isError and structuredContent. Stage 5 changes it before Stage 6 sends the new fields (Decision 38), so no window opens; it then reads the same parts as the gateway's egress text (V9). Other clients: the gateway's listed tools declare no outputSchema, so no client validates structured results, and a client that ignores isError reads the same text as before.
12. **Callers parsing new part kinds.** Only replies with several parts are affected. The demo agents send one text part, and goldens cover data and file parts, withheld files included.
13. **The neutrality ratchet.** Neutral words, no @Order or "order" token, events outside intent, and no new allow rows; GatewayAuditService and BuiltInRecognizers are in its scope.
14. **Alpha Vantage quota.** The per-stage budget, and the broker's check tools for conformance proof.
15. **Secrets.** Decisions 29 and 37, Stage 2: every record and log line written from Stage 2 on is masked, and M2's tables keep only an address's origin and digest. What remains:
    - copies stored before Stage 2 (open item 1, section 12);
    - a value shorter than 8 characters isn't masked;
    - a credential the gateway doesn't hold (an agent's own) isn't known;
    - what agents receive isn't masked: a reply that repeats the gateway's key reaches the agent, as today. Named; a separate change (section 10), built on 2026-12-27. The sample agents no longer write result text to their logs (Stage 5, V10); their REPLY lines (AG/agent_server.py:50, and the billing and refund agents) still log the model's own reply, which could repeat a value from a result. Named; outside M2 (section 10).
16. **Several gateway instances on one database** (not today). Native upserts keep rows consistent; duplicate events are possible until M18, and the in-memory guard covers one instance.
17. **Size of the milestone.** 8 one-repository commits, each with its own tests and live check.
18. **Upgrading the agents' A2A library re-pins every card (O4).** The CARD pin covers every top-level member except signatures, skills and version, so moving the sample agents from a2a-sdk 0.3.26 to 1.x (1.1.2 already sits in their .venv) changes protocolVersion, the transport members (preferredTransport, supportedInterfaces), capabilities and url forms: all 4 CARD rows CHANGED, and the SKILL rows too if the modes' or security's shape moves. Contained (V25): requirements-lock.txt pins a2a-sdk 0.3.26 (the image installs from it, Dockerfile:13-14; the local agents run from .venv03, start-agents.sh:22), while requirements.txt's bound (>=0.3,<0.4) alone would still allow a 0.3.x bump. Any a2a-sdk change, 0.3.x included, is made on purpose, with OfflinePins run over the new cards first to list each change. From M4 each changed card returns to review (plan :407), and from M5 its skills are treated as unknown until approved; the review then shows honest CHANGED events with their member names.
19. **An imported agent's pins move at the next restart (O2).** They follow the card it serves (Decision 16); differences show as CHANGED and re-importing flips them back. Contained: the events name the members; admins import the card the agent serves; M4 drafts from these CHANGED events like any other.
20. **File parts (O6).** Inline files that aren't text, or are over 1 MiB, are withheld with a sentence; a file by reference passes as a link whose content the gateway never reads, like an MCP resource link. Pre-existing and unchanged: MCP image, audio and blob blocks reach agents unread by the egress check (Decision 12 skips them). Named so they aren't mistaken for checked.
21. **Pre-existing: an MCP server and an A2A agent with the same name evict each other's registry entries (O12).** CapabilityRegistryService.java:42-52 evicts by owner name in one index both protocols share, and A2aCapabilityRegistrar.deregister (:58-61) does the same. M2 doesn't fix it: pins stay apart (keyed by protocol), and the evicted owner's rows stay ACTIVE, since an eviction marks nothing. Listed beside the same-name-in-two-tenants note (Decision 9). From M2 the eviction shows at once (V2, NEW-9): adding, importing or removing an agent that shares a tool server's name makes both doors drop the server's tools (HttpMcpServerInitializer.java:265-400, with one tools list-changed notice at :365-366 and a broadcast record at :393; StatelessMcpServerInitializer.java:154-175), and the filter cache drop them from every grant. Before M2 the doors kept listing them until the server's next connect, notice or disconnect. That notice is risk 6's hazard, in this case only. M2 doesn't refuse clashing names: the finding asked only that the risk be listed. DoorsStaySilentOnAgentChangesTest fixes the behaviour in place.
22. **Pre-existing: the import route reads the whole posted body with no size limit** (A2aAdminController.java:86, @RequestBody String). M2 caps each card at 256 KiB; the route is admin-only and open until M5's sign-in.
23. **KnownSecrets is static.** Values learned in one test stay for that JVM. Contained: tests use distinctive values and clear them afterwards, and a clean text comes back unchanged.

## 10. Deferred

- **M3:** labels keyed by tenant, endpoint fingerprint and pin; reference-pack pins via OfflinePins; pre-fill on rename.
- **M4:**
  - a setup listener on CapabilitySnapshotChangedEvent;
  - the NIGHTLY and CHECK_AGAIN triggers (reserved);
  - signature verification with Rfc8785, including a jku policy, with four outcomes (O5): verified; unsigned; can't be verified (an unknown algorithm, a key the policy can't fetch, or a card older than A2A 1.0 that fails the strict check, since signers of that line, a2a-sdk 0.3.x among them, used another JSON form: a2a/utils/helpers.py:369-379 drops default values and escapes non-ASCII); and bad. Only bad blocks a card's skills; can't be verified is shown and treated as unsigned, which an attacker could reach anyway by removing the signature;
  - drafting, including flagging dispatchers such as TOOL_CALL;
  - /api/admin/intent/setup;
  - a nightly check that marks REMOVED, with REMOVED events and a NIGHTLY sync row, every owner whose tool-server configuration or agent row no longer exists in that tenant, so a removal lost to a failed write, a shutdown or a crash is healed (risk 4, V3). The sync row says NIGHTLY, the trigger M4 already reserves, because ADMIN_REMOVE would record an admin action that didn't happen. Basis: level-triggered reconciliation of stored state against the source of truth, the same convergence M2 relies on for listings.
- **M5:**
  - the wording-only rule over the stored texts;
  - title and outputSchema to agents for approved pins with conforming results;
  - unknown-on-change enforcement;
  - handling FORMAT_UPGRADED.
- **M14:** publishing resource templates.
- **M15:**
  - result _meta (the waiting handle), dropping the gateway's own io.whiteswansec/toolError key from a tool's _meta;
  - carrying an interrupted task (input-required, auth-required) as a hold instead of a failure.
- **M17:** enforced output-schema checks, reusing SchemaGuard.
- **M18:** a pinner across several instances, with a sequence that orders listings across them.
- **After the plan:**
  - the MCP library upgrade (fields 0.12.1 drops);
  - raising the upstream protocol version.
- **Folded into M2 (Decision 37, Stage 2):** masking configured credentials in every record and log line written from then on. The first draft left this to a separate fix.
- **Outside M2, named in risks:**
  - removing the gateway's own credentials from what agents receive (risk 15): a product change, since it changes what agents get (built on 2026-12-27);
  - the sample agents' REPLY log lines, which log the model's own reply (risk 15); their tool-result lines are changed in Stage 5 (V10);
  - a size limit on the whole import body (risk 22);
  - checking binary content in MCP results (risk 20).
- **The owner's decisions:** section 12.

## 11. Plan text corrections (G/docs/features/intent-authz/intent-engine-plan.md)

**Applied 2026-12-14 (Step 25).** Each correction was matched by its text, since the plan's line numbers moved after these were written.

Line numbers are the staged plan's on 2026-12-13. Decision 34 re-checks them against the tree M1's last commit leaves, before Stage 1 applies them.

**:163.** "- Also: upstream pins, structured results, conforming output schemas, resource templates, IME as typed, console skills from the gateway, low risk the only card-free tier (M2-M22)." becomes (E12):

"- Also: pins of each definition as the gateway reads it, structured results, conforming output schemas, resource templates, IME as typed, console skills from the gateway, low risk the only card-free tier (M2-M22)."

**:243.** "1) Keep what was declared (title, description, schemas, MCP hints, skill tags and examples); pin the upstream definition." becomes:

"1) Keep what was declared (title, description, input and output schemas, MCP hints, skill tags, examples, modes and security); pin each definition as the gateway reads it, in RFC 8785 form with a format tag (M2)."

**:258.** The M2 row becomes:

"| M2 | Keep what servers and agents declare; pin every capability | L | All 137 tools (133 Alpha Vantage, 4 broker), both server declarations, 4 skills and 4 agent cards pinned and unchanged across two restarts and a reconnect, every listing after a restart applied; the broker's three check tools record one conforming, one wrong and one missing structured result. | 6, 9, 10 |"

**:368-382, the whole M2 section.** Replace everything from the "### M2." heading through its "*Fixes gaps: ...*" footer with:

```
### M2. Keep what servers and agents declare; pin every capability

**Scope.** The gateway keeps what every MCP server and A2A agent declares, with a fingerprint and its history. MCP: each tool's title, description, input schema (the six keys the library reads), whole output schema and six hints (today name, description, inputSchema: McpCapabilityRegistrar.java:181-188); prompts and resources with titles; resource templates, listed and kept but not published (not listed today, McpSessionManager.java:282-317), and counted as offered only when the server offers resources; the server's name, title, instructions and agreed protocol version (stored as null today, McpSessionManager.java:149, :360); prompt and resource change notices re-list like tool notices (:102-105). A2A: each skill's tags, examples, modes and security and the card itself, from the card as fetched or as posted on import, with its signatures' headers recorded, not checked (A2aCapabilityRegistrar.java:36-55); after a restart an imported agent is recorded from the card it serves. Cards are fetched with time and size limits (256 KiB per card), following only redirects that keep the scheme, host and port, plus the same host's move from http on port 80 to https on port 443 (today any redirect except https to http, A2aAgentIngestionService.java:141). Adding, importing or removing an agent now also announces the registry change after commit, so agents' skill access is updated at once (today only a tool server's connect, notice or disconnect does, McpSessionManager.java:157, :371, :486); a failure there never changes the admin's answer. Tables intent_capability_snapshot (a row per declared item, server and card: fingerprint, published name, endpoint fingerprint, first/last seen, ACTIVE, GONE or REMOVED), intent_capability_definition and intent_capability_event (append-only history), intent_capability_sync and intent_capability_result_check, written after commit by one background queue that compares fingerprints (every sync re-inserts the registry rows, McpCapabilityRegistrar.java:157-162), each write in a new transaction; a late listing is skipped by an in-memory check that starts empty at every boot. GONE only for a kind whose listing completed; REMOVED only when an admin deletes the server or agent; a disconnect marks nothing; a card that can't be fetched at startup is recorded as a sync that completed nothing; a declaration that can't be put in standard form is skipped with a note and never stops a server's registration. Fingerprint = SHA-256 of the RFC 8785 form of the definition as the gateway reads it, with a format tag. ws.gateway.intent.setup.enabled (with background jobs) gates every setup writer; both test annotations turn it off, and only throwaway-database tests turn it on. A tool server's own configured key or password becomes '[credential removed]' in every field of every record and in every log line written from then on, and a new built-in data detector reports it reaching an agent (today a rate-limit reply copies Alpha Vantage's key into records); what agents receive is unchanged. Tool results reach agents whole: every content block, structuredContent and the tool's own isError (McpAdapter.java:78-83 keeps content only; ToolCallOrchestrator.java:45 sends false for every tool result, and only the gateway's own refusals carry true, :42-43). Before the gateway sends them, the sample agents learn to read every part the egress check reads, a structured-only result as its JSON, and any result flagged as an error as a call that did not succeed (mcp_tools.py:102-109), and they stop writing result text to their logs; live and reprocessed results give the egress check one text; results are checked against the declared output schema and recorded per fingerprint, never enforced (M17). Another agent's reply reaches the caller whole: every part, its artifacts and its real final state (today only the first text part, A2aMessageMapper.java:113, and a task that ended failed reads as completed, :112); a file in it passes inline only when it's text of at most 1 MiB, otherwise a plain sentence takes its place. A call naming a capability of another kind, such as a tool's name sent to the agent-to-agent door as a skill, reads as not found for a caller that isn't a registered agent; registered agents are refused as not permitted, as today, because their grants are checked first.

**Files.** J/capabilityRegistry/pin/{Rfc8785, Pins, PinFormat, DeclaredCapability, EndpointFingerprint}.java, J/capabilityRegistry/event/{CapabilitySyncEvent, CapabilityOwnerRemovedEvent, CapabilitySnapshotChangedEvent, ListingSequence, AfterCommit}.java, J/common/crypto/{KnownSecrets, MaskedMessageConverter, MaskedThrowableConverter}.java, J/protocol/mcp/capability/pin/McpDefinitions.java, J/protocol/a2a/capability/pin/A2aDefinitions.java, J/protocol/mcp/outbound/config/{ListingOutcomes, RelistWorker}.java, J/protocol/mcp/outbound/McpErrors.java, J/protocol/mcp/outbound/service/ToolResultObserver.java, J/protocol/mcp/result/McpResultText.java, J/protocol/a2a/capability/{AgentCardFetcher, CardSignatures}.java, J/protocol/a2a/reply/A2aReply.java, J/postprocessor/service/RecordText.java, J/intent/setup/{SetupGate, SetupExecutors, CapabilityPinner, CapabilitySnapshotStore, SnapshotDiff, OfflinePins, ResultConformanceChecker, SchemaGuard, PinScopedSchemaValidator}.java and five entities with repositories (new); J/protocol/mcp/{capability/service/McpCapabilityRegistrar, outbound/config/McpSession, outbound/config/McpSessionManager, outbound/config/McpClientInitializer, outbound/service/McpClientService, outbound/service/ServerConfigService}.java, J/protocol/a2a/{capability/A2aAgentIngestionService, web/A2aAdminController, source/DiscoveredAgent, source/SelfDescribeAgentSource, source/AgentSourceReconciler, inbound/A2aMessageMapper}.java, J/orchestration/{HopOrchestrator, adapter/McpAdapter, adapter/A2aAdapter, model/CapabilityResult}.java, J/protocol/mcp/inbound/ToolCallOrchestrator.java, J/audit/service/GatewayAuditService.java, J/postprocessor/{service/PostProcessorReprocessService, service/EgressClassificationService, service/ClassifierRuleService, classifier/BuiltInRecognizers}.java, J/intent/IntentProperties.java, R/application.yml, R/logback.xml, G/src/test/java/com/ws/{SharedDevDatabaseTest, ThrowawayDatabaseTest}.java, and the existing gateway tests changed on purpose (ServerConfigServiceUrlSecretTest, A2aAgentIngestionServiceTest, AgentSourceReconcilerTest, GovernedFlowCharacterizationTest, McpAdapterApprovedToolTest, ApprovedRunTest, ToolCallOrchestratorCharacterizationTest, PostProcessorReprocessServiceTest, A2aAdapterTest); AG/{mcp_tools, agent_brain, mode_hooks, test_mode_hooks}.py, AG/test_mcp_result_text.py (new), AG/demo_tools/{server, test_server}.py

**Tests.**
- Identical re-syncs keep the fingerprint and first-seen; a description, hint or output-schema edit changes it, a server rename or version bump doesn't (a server's version bump is recorded beside its fingerprint), and a change of the server's own name moves only the server's fingerprint; the same card under another agent name or address keeps its fingerprints; a failed or partial listing marks nothing GONE, a kind the server doesn't offer is an empty listing even when an earlier kind failed, and a server that stops offering resources loses its templates too; a disconnect, reconnect or config edit marks nothing; a card that can't be fetched at startup marks nothing and records the failed sync; no listing after a restart is skipped; deleting a server marks its rows REMOVED, even with the queue full; a declaration that can't be fingerprinted never stops a server's registration; a test boot writes no setup rows
- A rate-limit reply that repeats the key, an error naming the full address, a long resource address cut to fit its column (and the full copy kept beside it) and a log line holding the key are all stored with '[credential removed]'; the startup log line names only the address's origin; a record with no known value is stored unchanged; the built-in detector list includes the new detector
- A value only in structuredContent reaches the agent and the egress check; the tool's own error reaches the agent as an error; the sample agents read it, and the gateway's own refusals, as a call that did not succeed, with the refusal's full text, read embedded text, links and a structured part the text doesn't carry, and log no result text; a tool declaring outputSchema but returning text still reaches the agent as text through every door, which lists no outputSchema, and is recorded as missing a structured result; another agent's multi-part reply arrives whole, a non-text, oversized or undecodable file in it is withheld with a sentence, and a failed, rejected, canceled or unfinished task never reads as completed
- A card whose address redirects to another server, another port or an unencrypted address, or more than 3 times, is refused, and the same host's move from http on port 80 to https on port 443 is followed; an imported card that differs from the one the agent serves is recorded as changed after a restart; adding, importing or removing an agent updates skill access at once, a failure after commit never changes the admin's answer, and the tool lists agents see change only when the agent shares a tool server's name; a tool's name sent to the agent-to-agent door as a skill reads as not found for a caller that isn't a registered agent, and a registered agent is still refused as not permitted

**Done when.** 137 tools, 2 server declarations, 4 skills and 4 agent cards pinned, unchanged across two restarts and a reconnect, with every listing after a restart applied and the agreed protocol version stored; an agent that is stopped at a restart has nothing marked gone and its failed card fetch recorded; the broker's three check tools record one conforming, one wrong and one missing structured result; the finance demo decides as before, the finance test net is identical and the report card's verdicts are unchanged.

**What people see.** Server records show the agreed protocol version; session records, the Test Connection log line and the startup log line no longer keep the address's query string; records and log lines written from then on show '[credential removed]' where a tool server's own key or password would have appeared (records stored before are unchanged), and data findings report a tool server's own key reaching an agent as a secret, from a new built-in detector the Rules tab lists; data findings and volumes also cover approved runs' error text and structured results the text doesn't repeat. For up to a day after each of these changes lands, the Insights tab may show a drift alert for a tool or skill, because the check recognizes the tool server's own key or reads more of its results or replies, not because the tool or agent changed. Adding, importing or removing an agent updates agents' skill access at once (before, grants that already named an added agent waited until a restart, a tool-server reconnect or an edit to those grants); adding or importing an agent whose name is also a tool server's name takes that server's tools away from agents at once, with one notice that the tool list changed (before, at the server's next reconnect). Agent cards over 256 KiB, and cards whose address redirects to a different server or to an unencrypted address, or too many times, are refused, and a failed add says why in plain words; an agent already registered at such an address has no skills after the next restart, and its detail and health views show it unreachable, while the card of an agent whose address moves from http on port 80 to https on port 443 on the same host is still read. The sample agents describe a result with no text as 'The tool returned no text.', and one holding only an embedded document or a link as its text, or its name and address, instead of an object dump; they read every result flagged as an error as 'The call did not succeed: ...' (today the gateway's own refusals, such as denied, waiting for approval or not connected; from this work also a tool's own errors), and no longer write tool results to their logs. Agents and the console get a tool's own error flag and its structured result, and the console shows such a call as failed; the run read-out and the gateway's run report say 'sent, the tool reported a failure' for such steps, and the audit page counts them as errors; a tool that returns no content blocks now works; an approved run's text also shows a structured result that the text doesn't repeat. Callers of another agent get its whole reply and real final state, an unfinished reply reads as failed with a plain sentence, any file that couldn't be checked is replaced by a plain sentence, and the person's step list says 'it was sent, but the other side reported a problem' for those steps; a request that names a capability of another kind, such as a tool's name sent to the agent-to-agent door as a skill, from a caller that isn't a registered agent, gets the same not-found answer as an unknown name, and registered agents are refused as not permitted before the name is looked up, as today.

*Fixes gaps: #6, #9, #10, and part of #21 (a tool server's own key kept out of new records and log lines). Folds in: old feas. 19, nice 3, FE-M4, FE-S2, FE-S4, FE-S6, PP-S7. Effort: L.*
```

**:401.** Four replacements in M4's Scope (the fourth added by NEW-12, carrying risk 4's fix into the plan):
- "A setup listener (async, one queue) on registry events" becomes "A setup listener (one queue) on M2's capability-change event".
- "plus a nightly check and 'check again' that re-fetch every MCP list and A2A card" becomes "plus a nightly check and 'check again' that re-fetch every MCP list and A2A card, the nightly check also marking as removed every server or agent whose configuration no longer exists (a removal M2 lost to a failed write, a shutdown or a crash)".
- "(today cards are read only at startup or ingest, A2aAgentIngestionService.java:124-137)" becomes "(M2 reads cards at startup and when an admin adds or imports an agent; the detail and health views fetch without recording)".
- "Agent card signatures are checked with an RFC 8785 canonicalizer: an unsigned card shows as unsigned, and a bad signature blocks the card's skills." becomes (O5):

  "Agent card signatures are checked with M2's RFC 8785 class, with four outcomes: verified; unsigned; can't be verified (an unknown algorithm, a key the key policy can't fetch, or a card older than A2A 1.0 that fails the strict check, since signers of that line, such as a2a-sdk 0.3.x, used another JSON form: a2a/utils/helpers.py:369-379); and bad. Only a bad signature blocks the card's skills; can't be verified is shown and treated as unsigned."

**:403.** "J/protocol/a2a/capability/{AgentCardSignatureVerifier, Rfc8785Canonicalizer}.java (new)" becomes "J/protocol/a2a/capability/AgentCardSignatureVerifier.java (new; uses M2's J/capabilityRegistry/pin/Rfc8785.java)".

**:407.** In M4's Tests, "a card with a bad signature has its skills blocked" becomes (O5) "a card with a bad signature has its skills blocked, and a card signed by a2a-sdk 0.3.x reads as can't be verified, not bad".

**:750.** Becomes:

"- MCP Java SDK 0.12.1 lags the spec, so pins cover every field the library reads (name, title, description, the six input-schema keys, the whole output schema, the six hints), not fields it drops."

**After :750, a new risk line (O4, V25):**

"- Upgrading the sample agents' A2A library from 0.3 to 1.x changes every agent card's fingerprint, and maybe its skills'; from M4 each changed card goes back to review, and from M5 its skills are treated as unknown until approved. The library is pinned to 0.3.26 (requirements-lock.txt), and any change to it, 0.3.x included, is made on purpose with the new fingerprints listed first (M2)."

**:756.** Becomes:

"- Settled in M2: one RFC 8785 class (J/capabilityRegistry/pin/Rfc8785.java) serves pins and M4's card signatures; CanonicalJson keeps its current uses."

**After :760, two new open points (O8; the first also V11):**

"- For the owner: whether to delete or rewrite the copies of tool servers' API keys stored before M2 (the tool-server session records' address column, the rate-limit records, older log lines, and log files committed to the sample agents' repository). M2 keeps new copies out and changes no stored record."

"- For the owner: whether to add M2's pin contract test and its setup database tests to the CI safety net's required list (.github/scripts/safety_net_ran.py). A database test listed there fails CI wherever the runner has no PostgreSQL."

**:890.** "A2aAdapter.java:163-171, :192-208; A2aMessageMapper.java:102-103" becomes "A2aAdapter.java:163-173, :193-233; A2aMessageMapper.java:112-113".

**:894.** "Agent cards are read only at startup and on admin import, and their signatures aren't checked." becomes:

"Agent cards are read at startup and when an admin adds an agent (an imported card is taken as posted until the next restart reads the card the agent serves, and the detail and health views fetch without registering), and their signatures aren't checked."

**:900.** "The fingerprints cover what the gateway passes on to agents; upgrading the tool-server library comes after the plan." becomes:

"The fingerprints cover every field the gateway's tool-server library reads, which is more than it passes on to agents; fields the library doesn't read yet are covered after its upgrade, which comes after the plan."

**:902.** "M2 (a fingerprint of each tool's reviewed version)" becomes "M2 (a fingerprint of every declared tool, prompt, resource, template, skill and agent card, with its history)".

**:1211.** "Until then, the fingerprints cover what the gateway passes on to agents." becomes "Until then, the fingerprints cover every field the library reads."

**:1306.** "| FE-S4 pin on the published name | M2 (upstream definition) |" becomes (E12) "| FE-S4 pin on the published name | M2 (the definition as the gateway reads it, keyed by its upstream name, not the published name) |".

**:1308.** "| FE-S6 structuredContent unchecked | M2 |" becomes "| FE-S6 structuredContent unchecked | M2 (recorded per fingerprint), M17 (enforced) |".

**Unchanged and consistent:** :68, :189, :205, :386, :417, :422, :1300, :1304.

## 12. Open items for the owner (O8)

These two stay open. The design doesn't decide them.

1. **Copies of tool servers' API keys stored before M2.** Whether to delete them, or rewrite them with "[credential removed]". Deleting or rewriting stored records needs the owner's OK. Where they are:
   - the tool-server session records' address column (gateway_mcp_server_session.server_url, written with the full runtime address by McpSessionManager.java:169 until Stage 2);
   - the rate-limit audit records whose stored reply repeats the Alpha Vantage key (five found by the results-path review);
   - older log lines in the gateway's run logs. The gateway writes its log to the console only (R/logback.xml), so these live wherever that output was kept; a count-only scan on 2026-12-13 found no gateway log file in its repository or in the local run-log folder;
   - the sample agents' repository (V11): market_data.log, fundamentals.log and news.log at its root hold the rate-limit reply with a key-shaped value (6, 4 and 2 lines), and they are committed and pushed (present on origin/main); the tracked logs/market-data.log holds 2 such lines in its working copy (none committed yet). .gitignore lists *.log and logs/ (:4-5), but these files were committed before, so they stay tracked, and committing every changed file would record the new lines. Counts only; no value was printed.

   M2 makes no new copy (Decisions 29 and 37) and changes no stored record. A rewrite keeps the records' history and counts. A delete removes those rows from the audit history. Facts for the agents' repository, the choice left open (V11):
   - rewriting or deleting files in a pushed repository doesn't remove the copies from its history or from existing clones (temporary working copies on the build machine hold the same files);
   - GitHub's guidance for a secret that was pushed is to revoke or rotate it;
   - untracking the files changes the repository, so that is the owner's call too.
2. **The CI safety net's required list.** Whether to add M2's pin contract test (CapabilityPinContractTest) and its setup database tests (CapabilitySnapshotStoreDbTest, RemovalWhenQueueFullDbTest, ImportThenRestartPinsDbTest, SameAgentNameTwoTenantsDbTest, ToolResultCheckLoopbackTest) to .github/scripts/safety_net_ran.py (REQUIRED, :22). Facts for the choice:
   - the script fails CI when a listed class runs no tests or skips any (:40), and its named checks must run and pass;
   - the database tests skip where the runner has no PostgreSQL programs (ThrowawayDatabaseTest.java:53-61), so listing them makes CI depend on that;
   - the contract test is a pure unit test with no such dependency;
   - CI already runs all of them where it can, since it leaves out only the shared-dev-db and sibling-repos tags (ci.yml:57).
