package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStore;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The label reader the checks use (engine M3, build order step 34): each tenant's own approved labels from the label
 * store, read once per step. A label of one tenant never answers for another; a draft or retired label never decides;
 * a label approved while a step runs reaches the next step, never the running one; a label for one registration never
 * applies to a step that runs on another; and labels that can't be read leave the step not reviewed.
 */
class ToolLabelCatalogTest {

    static final String A = "tenant-a.local";
    static final String B = "tenant-b.local";

    private static final ToolLabel QUOTE = new ToolLabel(CapabilityType.TOOL, "srv_quote", ToolEffect.READ, "symbol",
            false, null, null, null, false, "n");
    private static final ToolLabel ORDER = new ToolLabel(CapabilityType.TOOL, "srv_order", ToolEffect.WRITE, "symbol",
            false, "side", "quantity", null, false, "n");
    private static final ToolLabel SKILL = new ToolLabel(CapabilityType.SKILL, "news.sentiment", ToolEffect.READ, null,
            false, null, null, null, true, "n");

    private static Hop hop(CapabilityType type, String name) {
        return new Hop(type, name, Map.of(), null, RequestContext.empty());
    }

    private static Hop resolved(CapabilityType type, String name, String server, String original) {
        Hop h = hop(type, name);
        h.resolve(server, original);
        return h;
    }

    // ── A tool changed since its label was approved (build order step 41) ─────────────────────────────

    @Nested
    @DisplayName("a tool changed since its label was approved")
    class Changed {

        @Test
        @DisplayName("wording only: the label still decides, and nothing reads as changed")
        void wordingDecides() {
            TestLabels.Fake labels = TestLabels.fake();
            labels.putFor(A, "srv", "order", ORDER, LabelStatus.APPROVED);
            labels.changed("srv", "order", StoredLabel.WORDING, "description");
            ToolLabelCatalog catalog = labels.catalog();
            Hop h = resolved(CapabilityType.TOOL, "srv_order", "srv", "order");
            assertThat(catalog.labelForHop(h, A)).contains(ORDER);
            assertThat(catalog.changedForHop(h, A)).isEmpty();
            assertThat(catalog.changedByKey(A, CapabilityType.TOOL, "srv", "order")).isEmpty();
        }

        @Test
        @DisplayName("beyond wording, or can't be told: no label decides, and the changed one is read with the step")
        void beyondWordingDecidesNothing() {
            for (String kind : new String[]{StoredLabel.CHANGED, StoredLabel.UNCLEAR, null}) {
                TestLabels.Fake labels = TestLabels.fake();
                labels.putFor(A, "srv", "order", ORDER, LabelStatus.APPROVED);
                labels.changed("srv", "order", kind, "inputSchema");
                ToolLabelCatalog catalog = labels.catalog();
                Hop h = resolved(CapabilityType.TOOL, "srv_order", "srv", "order");
                assertThat(catalog.labelForHop(h, A)).as(String.valueOf(kind)).isEmpty();
                assertThat(catalog.changedForHop(h, A)).as(String.valueOf(kind)).hasValueSatisfying(c -> assertThat(c)
                        .extracting(StoredLabel::owner, StoredLabel::key).containsExactly("srv", "order"));
                assertThat(catalog.changedByKey(A, CapabilityType.TOOL, "srv", "order")).isPresent();
                // Another tenant, or another tool, reads nothing.
                assertThat(catalog.changedByKey(B, CapabilityType.TOOL, "srv", "order")).isEmpty();
                assertThat(catalog.changedForHop(resolved(CapabilityType.TOOL, "srv_quote", "srv", "quote"), A))
                        .isEmpty();
            }
        }

        @Test
        @DisplayName("approved again, the label decides and nothing reads as changed")
        void approvedAgain() {
            TestLabels.Fake labels = TestLabels.fake();
            StoredLabel s = labels.putFor(A, "srv", "order", ORDER, LabelStatus.APPROVED);
            labels.changed(s.id(), StoredLabel.CHANGED, "inputSchema");
            labels.set(s.id(), 2, LabelStatus.APPROVED);
            ToolLabelCatalog catalog = labels.catalog();
            Hop h = resolved(CapabilityType.TOOL, "srv_order", "srv", "order");
            assertThat(catalog.labelForHop(h, A)).contains(ORDER);
            assertThat(catalog.changedForHop(h, A)).isEmpty();
            assertThat(catalog.changedByKey(A, CapabilityType.TOOL, "srv", "order")).isEmpty();
        }

        @Test
        @DisplayName("labels that can't be read: nothing reads as changed, and nothing throws")
        void unreadable() {
            LabelStore broken = new LabelStore(null, null, null, null, null) {
                @Override
                public TenantLabels deciding(String tenant) {
                    throw new IllegalStateException("database down");
                }
            };
            ToolLabelCatalog catalog = new ToolLabelCatalog(broken, null);
            assertThat(catalog.changedByKey(A, CapabilityType.TOOL, "srv", "order")).isEmpty();
            assertThat(catalog.changedForHop(resolved(CapabilityType.TOOL, "srv_order", "srv", "order"), A)).isEmpty();
            assertThat(catalog.changedForHop(null, A)).isEmpty();
        }
    }

    // ── Whose labels ────────────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("each tenant's own labels")
    class Tenants {

        @Test
        @DisplayName("tenant A's approved label never applies to tenant B, by step, by key or by name")
        void isolated() {
            TestLabels.Fake labels = TestLabels.fake();
            labels.putFor(A, "srv", "order", ORDER, LabelStatus.APPROVED);
            ToolLabelCatalog catalog = labels.catalog();

            assertThat(catalog.labelForHop(resolved(CapabilityType.TOOL, "srv_order", "srv", "order"), A))
                    .contains(ORDER);
            assertThat(catalog.labelForHop(resolved(CapabilityType.TOOL, "srv_order", "srv", "order"), B)).isEmpty();
            assertThat(catalog.findByKey(B, CapabilityType.TOOL, "srv", "order")).isEmpty();
            assertThat(catalog.find(B, CapabilityType.TOOL, "srv_order")).isEmpty();
            assertThat(catalog.deciding(B)).isEmpty();
            assertThat(catalog.findByKey(A, CapabilityType.TOOL, "srv", "order")).isPresent();
            assertThat(catalog.find(A, CapabilityType.TOOL, "srv_order")).isPresent();
        }

        @Test
        @DisplayName("a step with no tenant gets no label at all")
        void noTenant() {
            ToolLabelCatalog catalog = TestLabels.fake().put("srv", "quote", QUOTE).catalog();
            assertThat(catalog.labelForHop(resolved(CapabilityType.TOOL, "srv_quote", "srv", "quote"), null)).isEmpty();
            assertThat(catalog.labelForHop(resolved(CapabilityType.TOOL, "srv_quote", "srv", "quote"), " ")).isEmpty();
            assertThat(catalog.findByKey(null, CapabilityType.TOOL, "srv", "quote")).isEmpty();
        }

        @Test
        @DisplayName("the step's own tenant stamp wins over the one passed in")
        void stampedTenantWins() {
            TestLabels.Fake labels = TestLabels.fake();
            labels.putFor(A, "srv", "order", ORDER, LabelStatus.APPROVED);
            Hop h = resolved(CapabilityType.TOOL, "srv_order", "srv", "order");
            h.stampMode(StepMode.failSafe(B));
            assertThat(labels.catalog().labelForHop(h, A)).isEmpty();
        }
    }

    // ── Which labels decide ─────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("which labels decide")
    class Statuses {

        @Test
        @DisplayName("approved and stale labels decide; a draft or a retired label decides nothing")
        void onlyApprovedAndStale() {
            for (LabelStatus status : LabelStatus.values()) {
                TestLabels.Fake labels = TestLabels.fake();
                labels.putFor(A, "srv", "order", ORDER, status);
                Optional<ToolLabel> got = labels.catalog()
                        .labelForHop(resolved(CapabilityType.TOOL, "srv_order", "srv", "order"), A);
                assertThat(got.isPresent()).as(status.name()).isEqualTo(status.applies());
            }
            assertThat(LabelStatus.APPROVED.applies()).isTrue();
            assertThat(LabelStatus.STALE.applies()).isTrue();
            assertThat(LabelStatus.DRAFT.applies()).isFalse();
            assertThat(LabelStatus.RETIRED.applies()).isFalse();
        }

        @Test
        @DisplayName("Build order step 85: a prompt or resource reads its own kind's label, keyed by its name, its "
                + "address or its address template; a tool's label at the same key isn't one")
        void promptsAndResources() {
            ToolLabel brief = new ToolLabel(CapabilityType.PROMPT, "srv_brief", ToolEffect.READ, "flight", false, null,
                    null, null, true, "n");
            ToolLabel board = new ToolLabel(CapabilityType.RESOURCE, "srv_board", ToolEffect.READ, null, false, null,
                    null, null, true, "n");
            ToolLabel status = new ToolLabel(CapabilityType.RESOURCE_TEMPLATE, "srv_status", ToolEffect.READ, "n",
                    false, null, null, null, true, "n");
            ToolLabelCatalog catalog = TestLabels.fake().put("srv", "quote", QUOTE).put("srv", "brief", brief)
                    .put("srv", "flights://board", board).put("srv", "flights://{n}/status", status).catalog();
            assertThat(catalog.forHop(resolved(CapabilityType.PROMPT, "srv_quote", "srv", "quote"), A)).isEmpty();
            assertThat(catalog.forHop(resolved(CapabilityType.RESOURCE, "srv_quote", "srv", "quote"), A)).isEmpty();
            assertThat(catalog.find(A, CapabilityType.PROMPT, "srv_quote")).isEmpty();
            assertThat(catalog.labelForHop(resolved(CapabilityType.PROMPT, "srv_brief", "srv", "brief"), A))
                    .contains(brief);
            assertThat(catalog.labelForHop(resolved(CapabilityType.TOOL, "srv_brief", "srv", "brief"), A)).isEmpty();
            assertThat(catalog.labelForHop(resolved(CapabilityType.RESOURCE, "srv_board", "srv", "flights://board"), A))
                    .contains(board);
            Hop read = resolved(CapabilityType.RESOURCE, "srv_status", "srv", "x");
            read.resolveTemplate("srv", "flights://{n}/status", Map.of("n", "BA117"));
            assertThat(catalog.labelForHop(read, A)).as("read through its template").contains(status);
            ToolLabelCatalog plainAtTemplate = TestLabels.fake().put("srv", "flights://{n}/status",
                    new ToolLabel(CapabilityType.RESOURCE, "srv_status", ToolEffect.READ, null, false, null, null, null,
                            true, "n")).catalog();
            Hop again = resolved(CapabilityType.RESOURCE, "srv_status", "srv", "x");
            again.resolveTemplate("srv", "flights://{n}/status", Map.of("n", "BA117"));
            assertThat(plainAtTemplate.labelForHop(again, A)).as("a plain resource's label isn't a template's")
                    .isEmpty();
        }

        @Test
        @DisplayName("Build order step 85: the kind a label is kept under, and the key a registration has")
        void kindsAndKeys() {
            assertThat(ToolLabelCatalog.labelType(CapabilityType.TOOL, "x")).isEqualTo(CapabilityType.TOOL);
            assertThat(ToolLabelCatalog.labelType(CapabilityType.SKILL, "x")).isEqualTo(CapabilityType.SKILL);
            assertThat(ToolLabelCatalog.labelType(CapabilityType.PROMPT, "{x}")).isEqualTo(CapabilityType.PROMPT);
            assertThat(ToolLabelCatalog.labelType(CapabilityType.RESOURCE, "f://board"))
                    .isEqualTo(CapabilityType.RESOURCE);
            assertThat(ToolLabelCatalog.labelType(CapabilityType.RESOURCE, "f://{id}"))
                    .isEqualTo(CapabilityType.RESOURCE_TEMPLATE);
            assertThat(ToolLabelCatalog.labelType(CapabilityType.RESOURCE, null)).isEqualTo(CapabilityType.RESOURCE);
            assertThat(ToolLabelCatalog.labelType(CapabilityType.RESOURCE_TEMPLATE, "f://{id}"))
                    .as("a step is never of the template kind itself").isNull();
            assertThat(ToolLabelCatalog.labelType(null, "x")).isNull();
            CapabilityDescriptor resource = CapabilityDescriptor.builder().publicName("srv_board").originalName("board")
                    .serverConfigName("srv").type(CapabilityDescriptor.CapabilityType.RESOURCE)
                    .resourceUri("f://board").build();
            CapabilityDescriptor prompt = CapabilityDescriptor.builder().publicName("srv_brief").originalName("brief")
                    .serverConfigName("srv").type(CapabilityDescriptor.CapabilityType.PROMPT).build();
            assertThat(ToolLabelCatalog.registeredKey(CapabilityType.RESOURCE, resource)).isEqualTo("f://board");
            assertThat(ToolLabelCatalog.registeredKey(CapabilityType.PROMPT, prompt)).isEqualTo("brief");
            assertThat(ToolLabelCatalog.registeredKey(CapabilityType.RESOURCE, null)).isNull();
        }

        @Test
        @DisplayName("lookups are exact: case, spaces, another kind, or a missing name find nothing")
        void exact() {
            ToolLabelCatalog catalog = TestLabels.fake().put("srv", "quote", QUOTE).put("news", "sentiment", SKILL)
                    .catalog();
            assertThat(catalog.find(A, CapabilityType.TOOL, "srv_quote")).isPresent();
            assertThat(catalog.find(A, CapabilityType.TOOL, "SRV_QUOTE")).isEmpty();
            assertThat(catalog.find(A, CapabilityType.TOOL, "srv_quote ")).isEmpty();
            assertThat(catalog.find(A, CapabilityType.SKILL, "srv_quote")).isEmpty();
            assertThat(catalog.find(A, CapabilityType.TOOL, null)).isEmpty();
            assertThat(catalog.find(A, null, "srv_quote")).isEmpty();
            assertThat(catalog.findByKey(A, CapabilityType.TOOL, "srv", "QUOTE")).isEmpty();
            assertThat(catalog.findByKey(A, CapabilityType.SKILL, "news", "sentiment")).isPresent();
            assertThat(catalog.findByKey(A, CapabilityType.TOOL, "news", "sentiment")).isEmpty();
        }

        @Test
        @DisplayName("two registrations with the same public name: only the server and tool name find each label")
        void sharedName() {
            ToolLabel one = new ToolLabel(CapabilityType.TOOL, "a_b_c", ToolEffect.READ, null, false, null, null,
                    null, false, "n");
            ToolLabel two = new ToolLabel(CapabilityType.TOOL, "a_b_c", ToolEffect.WRITE, "x", false, null, null,
                    null, false, "n");
            TestLabels.Fake labels = TestLabels.fake().put("a", "b_c", one).put("a_b", "c", two);
            ToolLabelCatalog catalog = labels.catalog();
            assertThat(catalog.find(A, CapabilityType.TOOL, "a_b_c")).isEmpty();
            assertThat(catalog.findByKey(A, CapabilityType.TOOL, "a", "b_c").map(StoredLabel::label)).contains(one);
            assertThat(catalog.findByKey(A, CapabilityType.TOOL, "a_b", "c").map(StoredLabel::label)).contains(two);

            // Before the step is matched to its server: no label, and nothing kept, so the matched read decides.
            Hop h = hop(CapabilityType.TOOL, "a_b_c");
            assertThat(catalog.labelForHop(h, A)).isEmpty();
            assertThat(h.labelRead()).isNull();
            h.resolve("a_b", "c");
            assertThat(catalog.labelForHop(h, A)).contains(two);
        }
    }

    // ── One label per step ──────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("one label per step")
    class OncePerStep {

        @Test
        @DisplayName("a step reads its label once: every later check of the step gets the same answer")
        void readOnce() {
            TestLabels.Fake labels = TestLabels.fake().put("srv", "order", ORDER);
            ToolLabelCatalog catalog = labels.catalog();
            Hop h = resolved(CapabilityType.TOOL, "srv_order", "srv", "order");
            assertThat(catalog.labelForHop(h, A)).contains(ORDER);
            assertThat(catalog.labelForHop(h, A)).contains(ORDER);
            assertThat(catalog.forHop(h, A)).isPresent();
            assertThat(labels.reads()).isEqualTo(1);
        }

        @Test
        @DisplayName("a label approved while a step runs reaches the next step, never the running one")
        void approvedMidRequest() {
            TestLabels.Fake labels = TestLabels.fake();
            ToolLabelCatalog catalog = labels.catalog();
            Hop first = resolved(CapabilityType.TOOL, "srv_order", "srv", "order");
            assertThat(catalog.labelForHop(first, A)).isEmpty(); // not reviewed when the step started

            labels.put("srv", "order", ORDER); // approved now

            assertThat(catalog.labelForHop(first, A)).as("the running step keeps its first read").isEmpty();
            Hop next = resolved(CapabilityType.TOOL, "srv_order", "srv", "order");
            assertThat(catalog.labelForHop(next, A)).as("the next step reads the approved label").contains(ORDER);
        }

        @Test
        @DisplayName("a label retired while a step runs doesn't change that step either")
        void retiredMidRequest() {
            TestLabels.Fake labels = TestLabels.fake().put("srv", "order", ORDER);
            ToolLabelCatalog catalog = labels.catalog();
            Hop first = resolved(CapabilityType.TOOL, "srv_order", "srv", "order");
            assertThat(catalog.labelForHop(first, A)).contains(ORDER);
            labels.clear();
            assertThat(catalog.labelForHop(first, A)).contains(ORDER);
            assertThat(catalog.labelForHop(resolved(CapabilityType.TOOL, "srv_order", "srv", "order"), A)).isEmpty();
        }

        @Test
        @DisplayName("two checks of one step reading at the same moment both decide with the read kept first")
        void twoReadsAtOnce() {
            TestLabels.Fake none = TestLabels.fake();
            TestLabels.Fake approved = TestLabels.fake().put("srv", "order", ORDER);
            Hop h = resolved(CapabilityType.TOOL, "srv_order", "srv", "order");
            AtomicInteger reads = new AtomicInteger();
            AtomicReference<ToolLabelCatalog> catalog = new AtomicReference<>();
            AtomicReference<Optional<ToolLabel>> other = new AtomicReference<>();
            LabelStore store = new LabelStore(null, null, null, null, null) {
                @Override
                public TenantLabels deciding(String tenant) {
                    if (reads.incrementAndGet() == 1) {
                        // While this check is still reading, the label is approved and another check of the same
                        // step reads it and keeps its read first.
                        other.set(catalog.get().labelForHop(h, tenant));
                        return none.store().deciding(tenant);
                    }
                    return approved.store().deciding(tenant);
                }
            };
            catalog.set(new ToolLabelCatalog(store, null));

            Optional<ToolLabel> slower = catalog.get().labelForHop(h, A);

            assertThat(other.get()).as("the check that kept its read first").contains(ORDER);
            assertThat(slower).as("the slower check decides with the read already kept, not its own")
                    .contains(ORDER);
            assertThat(catalog.get().labelForHop(h, A)).as("and so does every later check of the step")
                    .contains(ORDER);
            assertThat(reads.get()).isEqualTo(2);
        }
    }

    // ── Before the step is matched to its server ────────────────────────────────────────────────────────

    @Nested
    @DisplayName("before the step is matched to its server")
    class BeforeMatch {

        private CapabilityRegistryService registry(String publicName, String server, String original) {
            CapabilityRegistryService r = mock(CapabilityRegistryService.class);
            when(r.lookupByPublicName(anyString())).thenReturn(Optional.empty());
            when(r.lookupByPublicName(publicName)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                    .publicName(publicName).serverConfigName(server).originalName(original).build()));
            return r;
        }

        @Test
        @DisplayName("read by the registration its name has in the registry, and kept")
        void readThroughRegistry() {
            ToolLabel one = new ToolLabel(CapabilityType.TOOL, "a_b_c", ToolEffect.READ, null, false, null, null,
                    null, false, "n");
            ToolLabel two = new ToolLabel(CapabilityType.TOOL, "a_b_c", ToolEffect.WRITE, "x", false, null, null,
                    null, false, "n");
            TestLabels.Fake labels = TestLabels.fake().put("a", "b_c", one).put("a_b", "c", two);
            ToolLabelCatalog catalog = labels.catalog(registry("a_b_c", "a", "b_c"));
            Hop h = hop(CapabilityType.TOOL, "a_b_c");
            assertThat(catalog.labelForHop(h, A)).contains(one);
            assertThat(h.labelRead()).isNotNull();
            h.resolve("a", "b_c");
            assertThat(catalog.labelForHop(h, A)).contains(one);
        }

        @Test
        @DisplayName("a label read for one registration never applies once the step runs on another")
        void registryChangedInBetween() {
            TestLabels.Fake labels = TestLabels.fake().put("srv", "order", ORDER);
            ToolLabelCatalog catalog = labels.catalog(registry("srv_order", "srv", "order"));
            Hop h = hop(CapabilityType.TOOL, "srv_order");
            assertThat(catalog.labelForHop(h, A)).contains(ORDER);
            h.resolve("other-server", "order"); // the name now belongs to another server's tool
            assertThat(catalog.labelForHop(h, A)).isEmpty();
        }
    }

    // ── One address per label (build order step 35) ────────────────────────────────────────────────────

    @Nested
    @DisplayName("a label applies only where its server or agent is")
    class Addresses {

        private ToolLabelCatalog withLive(TestLabels.Fake labels, ServerAddresses.Live live) {
            ServerAddresses addresses = mock(ServerAddresses.class);
            when(addresses.live(any(), any(), any())).thenReturn(live);
            return new ToolLabelCatalog(labels.store(), null, addresses);
        }

        @Test
        @DisplayName("a server repointed to another address goes back to review; its labels apply again only if it "
                + "moves back")
        void repointed() {
            TestLabels.Fake labels = TestLabels.fake().put("srv", "order", ORDER);
            ToolLabelCatalog catalog = labels.catalog();
            assertThat(catalog.findByKey(A, CapabilityType.TOOL, "srv", "order")).isPresent();
            labels.moveTo("MCP", "srv", TestLabels.address("srv-moved"));
            assertThat(catalog.findByKey(A, CapabilityType.TOOL, "srv", "order")).isEmpty();
            assertThat(catalog.find(A, CapabilityType.TOOL, "srv_order")).isEmpty();
            assertThat(catalog.labelForHop(resolved(CapabilityType.TOOL, "srv_order", "srv", "order"), A)).isEmpty();
            assertThat(catalog.deciding(A)).isEmpty();
            labels.moveTo("MCP", "srv", TestLabels.address("srv"));
            assertThat(catalog.findByKey(A, CapabilityType.TOOL, "srv", "order")).isPresent();
        }

        @Test
        @DisplayName("a same-named server elsewhere inherits nothing; each address has its own label")
        void sameNameElsewhere() {
            TestLabels.Fake labels = TestLabels.fake().put("srv", "order", ORDER);
            ToolLabel looser = new ToolLabel(CapabilityType.TOOL, "srv_order", ToolEffect.READ, "symbol", false, null,
                    null, null, false, "n");
            StoredLabel there = labels.putAt("srv", "order", looser, TestLabels.address("other-host"));
            ToolLabelCatalog catalog = labels.catalog();
            assertThat(catalog.labelForHop(resolved(CapabilityType.TOOL, "srv_order", "srv", "order"), A))
                    .contains(ORDER);
            labels.moveTo("MCP", "srv", TestLabels.address("other-host"));
            assertThat(catalog.findByKey(A, CapabilityType.TOOL, "srv", "order"))
                    .hasValueSatisfying(l -> assertThat(l.id()).isEqualTo(there.id()));
            assertThat(catalog.labelForHop(resolved(CapabilityType.TOOL, "srv_order", "srv", "order"), A))
                    .contains(looser);
        }

        @Test
        @DisplayName("where the server is reached now wins over where it was last kept; an address that can't be "
                + "read applies no label")
        void liveWins() {
            TestLabels.Fake labels = TestLabels.fake().put("srv", "order", ORDER);
            assertThat(withLive(labels, ServerAddresses.Live.NOT_REACHED)
                    .findByKey(A, CapabilityType.TOOL, "srv", "order")).as("not reached: where it was kept")
                    .isPresent();
            assertThat(withLive(labels, new ServerAddresses.Live(true, TestLabels.address("srv")))
                    .findByKey(A, CapabilityType.TOOL, "srv", "order")).isPresent();
            assertThat(withLive(labels, new ServerAddresses.Live(true, TestLabels.address("new-host")))
                    .findByKey(A, CapabilityType.TOOL, "srv", "order")).as("reached elsewhere").isEmpty();
            assertThat(withLive(labels, new ServerAddresses.Live(true, null))
                    .findByKey(A, CapabilityType.TOOL, "srv", "order")).as("fails closed").isEmpty();
            assertThat(withLive(labels, new ServerAddresses.Live(true, TestLabels.address("new-host")))
                    .addressOf(A, "MCP", "srv")).isEqualTo(TestLabels.address("new-host"));
        }

        @Test
        @DisplayName("a server not reached whose kept rows show no one address applies no label")
        void unclearKeptAddress() {
            TestLabels.Fake labels = TestLabels.fake().put("srv", "order", ORDER).unclear("MCP", "srv");
            assertThat(labels.store().deciding(A).keptAddress("MCP", "srv")).isEmpty();
            assertThat(labels.catalog().findByKey(A, CapabilityType.TOOL, "srv", "order")).isEmpty();
            assertThat(withLive(labels, new ServerAddresses.Live(true, TestLabels.address("srv")))
                    .findByKey(A, CapabilityType.TOOL, "srv", "order")).as("reached where it was reviewed")
                    .isPresent();
        }

        @Test
        @DisplayName("the label in force now is read strictly for a held action: labels that can't be read throw")
        void applyingNowThrows() {
            LabelStore broken = mock(LabelStore.class);
            when(broken.deciding(anyString())).thenThrow(new IllegalStateException("database down"));
            assertThatThrownBy(() -> new ToolLabelCatalog(broken, null).applyingNow(A, CapabilityType.TOOL, "srv",
                    "order", "srv_order")).isInstanceOf(IllegalStateException.class);
            TestLabels.Fake labels = TestLabels.fake().put("srv", "order", ORDER);
            assertThat(labels.catalog().applyingNow(A, CapabilityType.TOOL, "srv", "order", "srv_order")).isPresent();
            assertThat(labels.catalog().applyingNow(A, CapabilityType.TOOL, null, null, "srv_order")).isPresent();
        }
    }

    // ── When labels can't be read ───────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("labels that can't be read leave the step not reviewed, and nothing throws")
    void readFailure() {
        LabelStore broken = mock(LabelStore.class);
        when(broken.deciding(anyString())).thenThrow(new IllegalStateException("database down"));
        ToolLabelCatalog catalog = new ToolLabelCatalog(broken, null);
        Hop h = resolved(CapabilityType.TOOL, "srv_order", "srv", "order");
        assertThat(catalog.labelForHop(h, A)).isEmpty();
        assertThat(catalog.findByKey(A, CapabilityType.TOOL, "srv", "order")).isEmpty();
        assertThat(catalog.find(A, CapabilityType.TOOL, "srv_order")).isEmpty();
        assertThat(catalog.deciding(A)).isEmpty();
        assertThat(catalog.forHop(null, A)).isEmpty();
    }

    // ── A review that fits its tool (engine plan M1) ───────────────────────────────────────────────────

    @Nested
    @DisplayName("matchesSchema")
    class MatchesSchema {

        private final ToolLabel movers = new ToolLabel(CapabilityType.TOOL, "srv_movers", ToolEffect.READ, null, false,
                null, null, null, false, "n");

        @Test
        @DisplayName("fits when the tool has every input the review names; extra inputs don't matter")
        void fits() {
            assertThat(ToolLabelCatalog.matchesSchema(ORDER,
                    "{\"properties\":{\"symbol\":{},\"side\":{},\"quantity\":{},\"note\":{}}}")).isTrue();
        }

        @Test
        @DisplayName("doesn't fit when an input it names is gone or renamed, or the tool shows no readable inputs")
        void doesNotFit() {
            assertThat(ToolLabelCatalog.matchesSchema(ORDER, "{\"properties\":{\"symbol\":{},\"side\":{},"
                    + "\"qty\":{}}}")).isFalse();
            assertThat(ToolLabelCatalog.matchesSchema(ORDER, null)).isFalse();
            assertThat(ToolLabelCatalog.matchesSchema(ORDER, "not json")).isFalse();
            assertThat(ToolLabelCatalog.matchesSchema(null, "{\"properties\":{}}")).isFalse();
        }

        @Test
        @DisplayName("a review naming no inputs always fits")
        void namesNoInputs() {
            assertThat(ToolLabelCatalog.matchesSchema(movers, null)).isTrue();
            assertThat(ToolLabelCatalog.matchesSchema(movers, "{\"properties\":{\"anything\":{}}}")).isTrue();
        }
    }
}
