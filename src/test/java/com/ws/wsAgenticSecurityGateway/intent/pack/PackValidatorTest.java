package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

import static java.util.Map.entry;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 46: the config pack validator. Each broken test pack has one mistake and is refused with its own
 * message; the finance pack passes with one flag (an order moves money with no amount, so it always asks); the catalogue
 * holds exactly the texts and limits the gateway has today; the gateway's limits, the tools' labels and what the tools
 * declare are applied as the plan says.
 */
class PackValidatorTest {

    static final PackValidator.Ceilings GATEWAY = PackValidator.Ceilings.of(new IntentProperties());
    static final String REFUND_PIN = "SyntheticRefundToolPin000000000000000000001";

    /** Each broken pack's one refusal: its rule and its message. */
    static final Map<String, String[]> REFUSED = Map.ofEntries(
            entry("broken-kind-separators", new String[]{PackValidator.KIND_SEPARATORS,
                    "\"A ticket\": its separators are left out before its shape is read, but its shape uses one of them "
                            + "(for example in \"T-0000\"), so such values could never be read. Take that character "
                            + "out of its separators or out of its shape."}),
            entry("broken-role-kinds-differ", new String[]{PackValidator.ROLE_KINDS_DIFFER,
                    "\"Tickets to read\" and \"A case to close\" read what it's about (target) as different kinds of "
                            + "value (\"A ticket\" and \"A case\"). A request keeps one list of values for each part, "
                            + "so every form must read a part as the same kind."}),
            entry("broken-sized-role", new String[]{PackValidator.ROLE_KIND,
                    "\"Copies of a ticket\" reads a quantity (quantity) as \"A batch\", but a quantity is compared by "
                            + "its size, so its kind must be a number, a whole number or an amount of money."}),
            entry("broken-unknown-text", new String[]{PackValidator.UNKNOWN_TEXT,
                    "\"A greeting\" isn't a text the gateway shows, so nobody would ever read it."}),
            entry("broken-text-fill", new String[]{PackValidator.TEXT_FILL,
                    "\"Another direction\" uses {verb}, which the gateway doesn't fill in for this text (it fills in "
                            + "{asked}, {call}, {calls}, {door}, {found}), so people would read it as written."}),
            entry("broken-text-internal", new String[]{PackValidator.TEXT_INTERNAL,
                    "\"Another direction\" would show people a rule id, which is the gateway's own detail; word it in "
                            + "plain words."}),
            entry("broken-text-one", new String[]{PackValidator.TEXT_ONE,
                    "\"A request that only reads\" has a wording for one, but its text names no number."}),
            entry("broken-unknown-limit", new String[]{PackValidator.UNKNOWN_LIMIT,
                    "\"Tickets a day\" isn't a limit the gateway has, so it would limit nothing."}),
            entry("broken-limit-unit", new String[]{PackValidator.LIMIT_UNIT,
                    "\"Calls one request may make\" is counted in \"tickets\"; it must be counted in calls."}),
            entry("broken-over-limit", new String[]{PackValidator.OVER_LIMIT,
                    "\"Tickets one request may name\" is 50 tickets, above the gateway's own limit of 10. A pack may "
                            + "only lower the gateway's limits."}),
            entry("broken-over-wait", new String[]{PackValidator.OVER_LIMIT,
                    "\"Reading asks the person\" waits 30 minutes for the person, longer than the gateway's own 10 "
                            + "minutes. A pack may only shorten the wait."}),
            entry("broken-slot-most", new String[]{PackValidator.OVER_LIMIT,
                    "\"Tickets to read\" lets one request name 50 values as what it's about, above the gateway's own "
                            + "limit of 10. A pack may only lower the gateway's limits."}),
            entry("broken-unknown-role", new String[]{PackValidator.UNKNOWN_ROLE,
                    "\"Tickets to read\" reads a part called \"deadline\", which isn't a part of a request the gateway "
                            + "reads (target, quantity, amount, recipient, direction, new-value, audience)."}),
            entry("broken-role-rule", new String[]{PackValidator.ROLE_RULE,
                    "\"Tickets to read\" reads what it's about (target) as \"exactly\"; it can only be read as "
                            + "\"is\"."}),
            entry("broken-role-kind", new String[]{PackValidator.ROLE_KIND,
                    "\"Tickets to read\" reads what it's about (target) without saying which kind of value it is."}),
            entry("broken-role-values", new String[]{PackValidator.ROLE_VALUES,
                    "\"A move\" reads which way it goes (direction), but its action \"Move a ticket\" doesn't list the "
                            + "words people use for each value (\"directions\")."}),
            entry("broken-unknown-field", new String[]{PackValidator.UNKNOWN_FIELD,
                    "\"Read tickets\" has \"synonyms\", which the gateway doesn't read for an action, so it would be "
                            + "ignored."}),
            entry("broken-word-twice", new String[]{PackValidator.WORD_TWICE,
                    "The word \"show\" asks for both \"Read tickets\" and \"Send tickets\", so the gateway couldn't "
                            + "tell which one a request asks for."}),
            entry("broken-shape-unsafe", new String[]{PackValidator.SHAPE_UNSAFE,
                    "\"A ticket\": its shape looks ahead or behind, names a group or sets flags."}),
            entry("broken-kinds-overlap", new String[]{PackValidator.KINDS_OVERLAP,
                    "\"A ticket\" and \"A case\" can both be read from the same text (for example \"T-0000\"), so the "
                            + "gateway couldn't tell which one a request names. Give each its own words people put "
                            + "next to it, or shapes that can't match the same text."}),
            entry("broken-open-change", new String[]{PackValidator.OPEN_CHANGE,
                    "\"A ticket to close\" changes things, so it can't reach values a request doesn't name: remove "
                            + "its open words and phrases. Only a form that reads may be open."}),
            entry("broken-wide-change", new String[]{PackValidator.WIDE_CHANGE,
                    "\"A ticket to close\" changes things, so no words can ask it for data about no one value: "
                            + "remove its wide words. Only a form that reads may list them."}),
            entry("broken-no-amount", new String[]{PackValidator.NO_AMOUNT_ASK,
                    "\"Refund\" moves money and its request names no amount, so it must ask the person every time: "
                            + "the pack needs an approval for it that asks every time."}),
            entry("broken-example-reading", new String[]{PackValidator.EXAMPLE_READING,
                    "\"Closing a ticket\" asks for a change, but the pack has no request form for a change."}),
            entry("broken-reach", new String[]{PackValidator.REACH,
                    "\"Read tickets\" only reads, but it relies on helpdesk_refund, whose label says it changes "
                            + "things. A request the gateway reads as asking only to read would reach it."}));

    static List<PackFile> broken() {
        return PackFiles.load("classpath*:intent/testpacks-broken/*/pack.json");
    }

    /** A help desk where the refund tool's label changes things and every other tool reads. */
    static PackValidator.Tool helpdesk(PackFile.Need n) {
        return new PackValidator.Tool(n.owner() + "_" + n.key(), Set.of("refund".equals(n.key()) ? "CHANGE" : "READ"),
                false, false, false);
    }

    /** The finance tools as their labels say: an order changes things, a report is sent; neither declares money. */
    static PackValidator.Tool finance(PackFile.Need n) {
        return new PackValidator.Tool(n.owner() + "_" + n.key(), Set.of("place_order".equals(n.key()) ? "CHANGE"
                : "SEND"), false, false, false);
    }

    static List<PackValidator.Finding> refusals(List<PackValidator.Finding> found) {
        return found.stream().filter(PackValidator.Finding::refuses).toList();
    }

    static List<PackFile.Item> edited(String json, Consumer<ObjectNode> edit) {
        return PackFile.read(PackFileTest.edit(json, edit)).items();
    }

    static ObjectNode itemOf(ObjectNode root, String section, String key) {
        for (var i : root.get("items")) {
            if (i.path("section").asText().equals(section) && i.path("key").asText().equals(key)) {
                return (ObjectNode) i;
            }
        }
        throw new AssertionError(section + "/" + key);
    }

    @Test
    @DisplayName("Each broken pack is read as a pack, then refused with its own message and nothing else")
    void eachBrokenPackRefusedWithItsOwnMessage() {
        List<PackFile> packs = broken();
        assertThat(packs).extracting(PackFile::name).containsExactlyInAnyOrderElementsOf(REFUSED.keySet());
        Set<String> messages = new HashSet<>();
        for (PackFile p : packs) {
            List<PackValidator.Finding> refused = refusals(PackValidator.check(p.items(), GATEWAY,
                    PackValidatorTest::helpdesk));
            String[] want = REFUSED.get(p.name());
            assertThat(refused).as(p.name()).singleElement().satisfies(f -> {
                assertThat(f.code()).isEqualTo(want[0]);
                assertThat(f.text()).isEqualTo(want[1]);
                assertThat(f.headline()).isEqualTo(PackValidator.HEADLINES.get(want[0]));
                assertThat(f.items()).isNotEmpty();
            });
            messages.add(refused.get(0).text());
        }
        assertThat(messages).as("every message its own").hasSize(REFUSED.size());
    }

    @Test
    @DisplayName("A refusal names the items it is about")
    void findingsNameTheirItems() {
        PackFile noAmount = broken().stream().filter(p -> p.name().equals("broken-no-amount")).findFirst()
                .orElseThrow();
        List<PackValidator.Finding> found = PackValidator.check(noAmount.items(), GATEWAY, null);
        assertThat(refusals(found)).singleElement().satisfies(f -> {
            assertThat(f.items()).containsExactly("ACTION/refund", "FORM/refund");
            assertThat(f.about(PackSection.FORM, "refund")).isTrue();
            assertThat(f.about(PackSection.FORM, "tickets")).isFalse();
        });
        assertThat(found).filteredOn(f -> !f.refuses()).singleElement().satisfies(f -> {
            assertThat(f.code()).isEqualTo(PackValidator.NO_AMOUNT);
            assertThat(f.headline()).isEqualTo("No amount: always asks");
            assertThat(f.text()).isEqualTo("\"Refund\" moves money and its request names no amount, so it asks the "
                    + "person every time.");
        });
    }

    @Test
    @DisplayName("The finance pack passes with one flag: an order moves money with no amount, so it always asks")
    void financePasses() {
        List<PackFile.Item> items = PackFile.read(PackFileTest.finance()).items();
        List<PackValidator.Finding> found = PackValidator.check(items, GATEWAY, PackValidatorTest::finance);
        assertThat(found).singleElement().satisfies(f -> {
            assertThat(f.level()).isEqualTo(PackValidator.Level.FLAG);
            assertThat(f.code()).isEqualTo(PackValidator.NO_AMOUNT);
            assertThat(f.items()).containsExactly("ACTION/order", "FORM/order");
            assertThat(f.text()).isEqualTo("\"Place an order\" moves money and its request names no amount, so it asks "
                    + "the person every time.");
        });
        assertThat(PackValidator.askingApproval(items, item(items, PackSection.FORM, "order"), found))
                .extracting(PackFile.Item::key, PackFile.Item::section).containsExactly("order", PackSection.APPROVAL);
        assertThat(PackValidator.askingApproval(items, item(items, PackSection.FORM, "research"), found)).isNull();
        assertThat(PackValidator.check(items, GATEWAY, null)).as("the pack alone: the same").isEqualTo(found);
    }

    @Test
    @DisplayName("A text people read may not show the gateway's own details, in its text or its wording for one")
    void textsShowNoInternalDetail() {
        List<PackFile.Item> items = edited(PackFileTest.finance(), root -> {
            ObjectNode body = (ObjectNode) itemOf(root, "WORDING", "open-room").get("body");
            body.put("text", "up to {limit} more (OPEN_ROOM_USED)");
            body.put("textOne", "one more, see 3f2b8c1e-9a4d-4c2b-8e7f-1a2b3c4d5e6f and OPEN_ROOM_USED");
        });
        String title = item(items, PackSection.WORDING, "open-room").title();
        assertThat(refusals(PackValidator.check(items, GATEWAY, PackValidatorTest::finance))).singleElement()
                .satisfies(f -> {
                    assertThat(f.code()).isEqualTo(PackValidator.TEXT_INTERNAL);
                    assertThat(f.headline()).isEqualTo("Shows the gateway's own details");
                    assertThat(f.items()).containsExactly("WORDING/open-room");
                    assertThat(f.text()).isEqualTo("\"" + title + "\" would show people a code name, an internal id, "
                            + "which is the gateway's own detail; word it in plain words.");
                });
        assertThat(refusals(PackValidator.check(PackFile.read(PackFileTest.finance()).items(), GATEWAY,
                PackValidatorTest::finance))).as("the shipped finance pack").isEmpty();
    }

    @Test
    @DisplayName("The made-up support desk passes: its refund names an amount, but amounts aren't checked yet")
    void supportDeskPasses() {
        List<PackFile.Item> items = PackFile.read(PackFileTest.supportDesk()).items();
        List<PackValidator.Finding> found = PackValidator.check(items, GATEWAY, PackValidatorTest::helpdesk);
        assertThat(refusals(found)).isEmpty();
        assertThat(found).singleElement().satisfies(f -> assertThat(f.text()).isEqualTo("\"Refund\" moves money and "
                + "the gateway doesn't check the amount its request names yet, so it asks the person every time."));
    }

    /** A travel desk where the seat change changes things and the itinerary is sent. */
    static PackValidator.Tool travel(PackFile.Need n) {
        return new PackValidator.Tool(n.owner() + "_" + n.key(), Set.of("change_seats".equals(n.key()) ? "CHANGE"
                : "SEND"), false, false, false);
    }

    @Test
    @DisplayName("The made-up travel desk passes (build order step 61): a kind of every format, told apart by their "
            + "words where their shapes would match the same text")
    void travelDeskPasses() {
        List<PackFile.Item> items = PackFile.read(PackFileTest.travelDesk()).items();
        List<PackValidator.Finding> found = PackValidator.check(items, GATEWAY, PackValidatorTest::travel);
        assertThat(refusals(found)).isEmpty();
        assertThat(found).singleElement().satisfies(f -> assertThat(f.text()).isEqualTo("\"Change the seats\" moves "
                + "money and the gateway doesn't check the amount its request names yet, so it asks the person every "
                + "time."));

        // Without their words, the number of seats, the bag weight and the fare can be read from the same text.
        List<PackValidator.Finding> wordless = refusals(PackValidator.check(edited(PackFileTest.travelDesk(), r -> {
            for (String k : new String[]{"seats", "bag-weight", "fare"}) {
                ((ObjectNode) itemOf(r, "KIND", k).get("body")).remove("words");
            }
        }), GATEWAY, PackValidatorTest::travel));
        assertThat(wordless).extracting(PackValidator.Finding::code).containsOnly(PackValidator.KINDS_OVERLAP)
                .hasSize(3);
        assertThat(wordless).extracting(PackValidator.Finding::text).anySatisfy(t -> assertThat(t).startsWith(
                "\"A fare\" and \"A number of seats\" can both be read from the same text (for example \""));
        // Words shared by two kinds don't tell them apart.
        assertThat(refusals(PackValidator.check(edited(PackFileTest.travelDesk(), r -> ((ArrayNode) itemOf(r, "KIND",
                "bag-weight").get("body").get("words")).add("seats")), GATEWAY, PackValidatorTest::travel)))
                .extracting(PackValidator.Finding::code).containsExactly(PackValidator.KINDS_OVERLAP);
        // A flight code written with its separators still can't be read as a booking reference, nor the other way.
        assertThat(refusals(PackValidator.check(edited(PackFileTest.travelDesk(), r -> {
            ((ObjectNode) itemOf(r, "KIND", "flight").get("body")).remove("words");
            ((ObjectNode) itemOf(r, "KIND", "booking").get("body")).remove("words");
        }), GATEWAY, PackValidatorTest::travel))).isEmpty();
    }

    @Test
    @DisplayName("The catalogue holds the texts and limits the gateway has today: the finance pack's, one for one")
    void catalogueIsTheGateways() {
        List<PackFile.Item> items = PackFile.read(PackFileTest.finance()).items();
        assertThat(items.stream().filter(i -> i.section() == PackSection.WORDING).map(PackFile.Item::key))
                .containsExactlyInAnyOrderElementsOf(PackCatalog.TEXTS.keySet());
        assertThat(items.stream().filter(i -> i.section() == PackSection.LIMIT).map(PackFile.Item::key))
                .containsExactlyInAnyOrderElementsOf(PackCatalog.LIMITS.keySet());
        assertThat(PackCatalog.ROLES.keySet()).contains("target", "direction", "quantity", "recipient", "amount");
        assertThat(PackCatalog.AMOUNTS_CHECKED).as("until the plan's M9 and M18").isFalse();
    }

    @Test
    @DisplayName("build order step 78: an alias is for a kind whose names are read as values and gives a value of it; "
            + "no name means two values; an example reads a name as a value only through an alias")
    void aliases() {
        String finance = PackFileTest.finance();
        assertThat(refusals(PackValidator.alone(PackFile.read(finance).items(), GATEWAY))).isEmpty();
        assertThat(refusals(PackValidator.alone(edited(finance, r -> PackFileTest.body(r, "ALIAS", "company-googl")
                .put("kind", "shares")), GATEWAY))).extracting(PackValidator.Finding::code, PackValidator.Finding::text)
                .containsExactly(org.assertj.core.groups.Tuple.tuple(PackValidator.ALIAS_UNUSED, "\"Alphabet\" is for "
                        + "\"A number of shares\", whose names are never read as values, so it would never be used."));
        assertThat(refusals(PackValidator.alone(edited(finance, r -> PackFileTest.body(r, "ALIAS", "company-googl")
                .put("value", "googl")), GATEWAY))).extracting(PackValidator.Finding::code, PackValidator.Finding::text)
                .containsExactly(org.assertj.core.groups.Tuple.tuple(PackValidator.ALIAS_VALUE, "\"Alphabet\": \"googl\" "
                        + "isn't written as a value of \"A company\"."));
        List<PackValidator.Finding> clash = refusals(PackValidator.alone(edited(finance, r -> {
            ObjectNode more = ((com.fasterxml.jackson.databind.node.ArrayNode) r.get("items")).addObject();
            more.put("section", "ALIAS").put("key", "company-goog").put("title", "Google class C");
            more.putObject("body").put("kind", "company").put("value", "GOOG").putArray("names").add("google");
        }), GATEWAY));
        assertThat(clash).extracting(PackValidator.Finding::code, PackValidator.Finding::text).containsExactly(
                org.assertj.core.groups.Tuple.tuple(PackValidator.ALIAS_CLASH, "The name \"google\" means GOOGL in "
                        + "\"Alphabet\" and GOOG in \"Google class C\", so the gateway couldn't tell which one a person "
                        + "means."));
        assertThat(clash.get(0).items()).containsExactly("ALIAS/company-googl", "ALIAS/company-goog");
        // the example "sell 3 shares of Intel" reads Intel as INTC: without its alias no request would take it
        List<PackValidator.Finding> example = refusals(PackValidator.alone(edited(finance, r -> {
            var list = (com.fasterxml.jackson.databind.node.ArrayNode) r.get("items");
            for (int i = 0; i < list.size(); i++) {
                if ("company-intc".equals(list.get(i).path("key").asText())) {
                    list.remove(i);
                    break;
                }
            }
        }), GATEWAY));
        assertThat(example).extracting(PackValidator.Finding::code).containsOnly(PackValidator.EXAMPLE_READING);
        assertThat(example).extracting(PackValidator.Finding::text).allMatch(t -> t.endsWith("reads \"Intel\" as "
                + "INTC, but no alias of the pack gives that name that value, so a request would take nothing from it."));
    }

    @Test
    @DisplayName("Limits follow the gateway's own: a gateway set lower refuses a pack value above it")
    void ceilingsComeFromTheGateway() {
        IntentProperties lower = new IntentProperties();
        lower.getCapture().setMaxTargets(4);
        lower.setReadTaskTtl(java.time.Duration.ofMinutes(10));
        List<PackValidator.Finding> refused = refusals(PackValidator.check(PackFile.read(PackFileTest.finance())
                .items(), PackValidator.Ceilings.of(lower), PackValidatorTest::finance));
        assertThat(refused).extracting(PackValidator.Finding::text).containsExactlyInAnyOrder(
                "\"Companies one request may name\" is 10 companies, above the gateway's own limit of 4. A pack may "
                        + "only lower the gateway's limits.",
                "\"How long a request that only reads lasts\" is 15 minutes, above the gateway's own limit of 10. A "
                        + "pack may only lower the gateway's limits.",
                "\"Research on companies\" lets one request name 10 values as what it's about, above the gateway's "
                        + "own limit of 4. A pack may only lower the gateway's limits.");
    }

    @Test
    @DisplayName("An item may rely only on tools that do no more than it says; a handover suits no item")
    void reach() {
        List<PackFile.Item> items = PackFile.read(PackFileTest.finance()).items();
        PackValidator.Tools sends = n -> new PackValidator.Tool(n.owner() + "_" + n.key(), Set.of("SEND"), false,
                false, false);
        assertThat(refusals(PackValidator.check(items, GATEWAY, sends))).extracting(PackValidator.Finding::text)
                .containsExactlyInAnyOrder(
                        "\"Place an order\" changes things, but it relies on broker_place_order, whose label says it "
                                + "sends things. An item must say everything the tools it relies on do.",
                        "\"An order\" changes things, but it relies on broker_place_order, whose label says it sends "
                                + "things. An item must say everything the tools it relies on do.");
        PackValidator.Tools reads = n -> new PackValidator.Tool(n.owner() + "_" + n.key(), Set.of("READ"), false,
                false, false);
        assertThat(refusals(PackValidator.check(items, GATEWAY, reads))).as("a tool that only reads suits any item")
                .isEmpty();
        PackValidator.Tools handsOver = n -> new PackValidator.Tool(n.owner() + "_" + n.key(), Set.of("HANDOVER"),
                false, false, false);
        assertThat(refusals(PackValidator.check(items, GATEWAY, handsOver))).hasSize(4)
                .allSatisfy(f -> assertThat(f.text()).contains("hands work to another agent"));
        PackValidator.Tools both = n -> new PackValidator.Tool(n.owner() + "_" + n.key(), Set.of("CHANGE", "SEND"),
                false, false, false);
        assertThat(refusals(PackValidator.check(items, GATEWAY, both))).as("each label of a tool counts").hasSize(4);
        PackValidator.Tools none = n -> new PackValidator.Tool(n.owner() + "_" + n.key(), Set.of(), false, false,
                false);
        assertThat(refusals(PackValidator.check(items, GATEWAY, none))).as("no label decides: nothing to compare")
                .isEmpty();
    }

    @Test
    @DisplayName("Money is read from the pack and from what its tools declare; unknown counts as money")
    void moneyFromTheTools() {
        List<PackFile.Item> items = edited(PackFileTest.finance(), root ->
                body(root, "ACTION", "order").remove("money"));
        assertThat(PackValidator.check(items, GATEWAY, PackValidatorTest::finance)).as("nothing says money")
                .isEmpty();
        PackValidator.Tools declaresMoney = n -> new PackValidator.Tool(n.owner() + "_" + n.key(),
                Set.of("place_order".equals(n.key()) ? "CHANGE" : "SEND"), "place_order".equals(n.key()), false, false);
        assertThat(PackValidator.check(items, GATEWAY, declaresMoney)).singleElement()
                .satisfies(f -> assertThat(f.items()).containsExactly("ACTION/order", "FORM/order"));
        PackValidator.Tools amountInput = n -> new PackValidator.Tool(n.owner() + "_" + n.key(),
                Set.of("place_order".equals(n.key()) ? "CHANGE" : "SEND"), false, "place_order".equals(n.key()),
                false);
        assertThat(PackValidator.check(items, GATEWAY, amountInput)).as("an amount input counts as money")
                .singleElement().satisfies(f -> assertThat(f.code()).isEqualTo(PackValidator.NO_AMOUNT));
        PackValidator.Tools unknown = n -> new PackValidator.Tool(n.owner() + "_" + n.key(),
                Set.of("place_order".equals(n.key()) ? "CHANGE" : "SEND"), null, false, false);
        assertThat(PackValidator.check(items, GATEWAY, unknown)).extracting(PackValidator.Finding::text)
                .containsExactly(
                        "\"Place an order\" may move money (what its tool declares couldn't be read) and its request "
                                + "names no amount, so it asks the person every time.",
                        "\"Send a report\" may move money (what its tool declares couldn't be read) and its request "
                                + "names no amount, so it asks the person every time.");

        // A tool that moves money, on an action with no approval that asks: refused in the tenant.
        List<PackFile.Item> noAsk = edited(PackFileTest.finance(), root -> {
            body(root, "ACTION", "order").remove("money");
            ArrayNode all = (ArrayNode) root.get("items");
            for (int k = all.size() - 1; k >= 0; k--) {
                if (all.get(k).path("section").asText().equals("APPROVAL")
                        && all.get(k).path("key").asText().equals("order")) {
                    all.remove(k);
                }
            }
        });
        assertThat(refusals(PackValidator.check(noAsk, GATEWAY, null))).as("the pack alone doesn't know").isEmpty();
        assertThat(refusals(PackValidator.check(noAsk, GATEWAY, declaresMoney))).singleElement()
                .satisfies(f -> assertThat(f.code()).isEqualTo(PackValidator.NO_AMOUNT_ASK));
    }

    @Test
    @DisplayName("An item written for another version of its tool than its label decides for is flagged")
    void otherVersion() {
        List<PackFile.Item> items = PackFile.read(PackFileTest.finance()).items();
        PackValidator.Tools moved = n -> new PackValidator.Tool(n.owner() + "_" + n.key(),
                Set.of("place_order".equals(n.key()) ? "CHANGE" : "SEND"), false, false, "send_report"
                .equals(n.key()));
        assertThat(PackValidator.check(items, GATEWAY, moved)).filteredOn(f -> f.code()
                .equals(PackValidator.OTHER_VERSION)).extracting(PackValidator.Finding::items)
                .containsExactlyInAnyOrder(List.of("ACTION/send"), List.of("FORM/send"), List.of("APPROVAL/send"));
        assertThat(PackValidator.check(items, GATEWAY, moved)).filteredOn(f -> f.items().equals(List.of("FORM/send")))
                .singleElement().satisfies(f -> {
                    assertThat(f.refuses()).isFalse();
                    assertThat(f.text()).isEqualTo("\"A report sent\" was written for another version of "
                            + "broker_send_report than the one its label decides for now. The gateway checks it against "
                            + "what both versions declare.");
                });
    }

    @Test
    @DisplayName("Overlapping kinds pass only when each has words of its own, none shared")
    void cueWordsSeparateKinds() {
        String overlap = resource("broken-kinds-overlap");
        List<PackFile.Item> separated = edited(overlap, root -> {
            body(root, "KIND", "ticket").putArray("words").add("ticket").add("tickets");
            body(root, "KIND", "case").putArray("words").add("case").add("cases");
        });
        assertThat(refusals(PackValidator.check(separated, GATEWAY, null))).isEmpty();
        List<PackFile.Item> shared = edited(overlap, root -> {
            body(root, "KIND", "ticket").putArray("words").add("ticket").add("number");
            body(root, "KIND", "case").putArray("words").add("case").add("number");
        });
        assertThat(refusals(PackValidator.check(shared, GATEWAY, null))).singleElement()
                .satisfies(f -> assertThat(f.code()).isEqualTo(PackValidator.KINDS_OVERLAP));
        List<PackFile.Item> oneSided = edited(overlap, root ->
                body(root, "KIND", "ticket").putArray("words").add("ticket"));
        assertThat(refusals(PackValidator.check(oneSided, GATEWAY, null))).as("both need words").hasSize(1);
    }

    @Test
    @DisplayName("The words of one action's values, and words asking and not asking, never clash")
    void wordsClash() {
        List<PackFile.Item> both = edited(PackFileTest.finance(), root -> {
            ((ArrayNode) body(root, "ACTION", "order").get("directions").get("SELL")).add("buy");
        });
        assertThat(refusals(PackValidator.check(both, GATEWAY, null))).extracting(PackValidator.Finding::text)
                .containsExactly("\"Place an order\": the word \"buy\" names two of its values (BUY and SELL), so the "
                        + "gateway couldn't tell which one was asked for.");
        List<PackFile.Item> askAndNot = edited(PackFileTest.finance(), root ->
                ((ArrayNode) body(root, "ACTION", "send").get("notWords")).add("forward"));
        assertThat(refusals(PackValidator.check(askAndNot, GATEWAY, null))).extracting(PackValidator.Finding::text)
                .containsExactly("\"Send a report\": the word \"forward\" is both a word that asks for it and one "
                        + "that doesn't.");
    }

    static ObjectNode body(ObjectNode root, String section, String key) {
        return (ObjectNode) itemOf(root, section, key).get("body");
    }

    static PackFile.Item item(List<PackFile.Item> items, PackSection section, String key) {
        return items.stream().filter(i -> i.section() == section && i.key().equals(key)).findFirst().orElseThrow();
    }

    static String resource(String brokenPack) {
        return PackFileTest.resource("intent/testpacks-broken/" + brokenPack + "/pack.json");
    }
}
