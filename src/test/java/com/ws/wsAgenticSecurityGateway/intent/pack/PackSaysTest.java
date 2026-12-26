package com.ws.wsAgenticSecurityGateway.intent.pack;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 45: what an admin reads about each config pack item before approving it. Every line comes from the
 * item's content, so the page can't say one thing while the item does another; other items are named by their titles.
 */
class PackSaysTest {

    static final PackFile FINANCE = PackFiles.load("classpath*:intent/packs/*/pack.json").get(0);
    static final PackFile SUPPORT = testPack("support-desk");
    static final PackFile AIRLINE = testPack("airline-desk");

    static PackFile testPack(String name) {
        return PackFiles.load("classpath*:intent/testpacks/*/pack.json").stream().filter(p -> p.name().equals(name))
                .findFirst().orElseThrow();
    }

    static List<String> says(PackFile p, String section, String key) {
        Map<String, String> titles = new HashMap<>();
        p.items().forEach(i -> titles.put(i.section().name() + "/" + i.key(), i.title()));
        PackFile.Item item = p.items().stream()
                .filter(i -> i.section().name().equals(section) && i.key().equals(key)).findFirst().orElseThrow();
        return PackSays.lines(item.section(), item.bodyJson(), titles);
    }

    @Test
    @DisplayName("Kinds: the pattern, the number, the address, capitals, names, the person's own words, the plural")
    void kinds() {
        assertThat(FINANCE.name()).isEqualTo("finance");
        assertThat(says(FINANCE, "KIND", "company")).containsExactly(
                "Written to match the pattern ^(?:[A-Z][A-Z0-9]{0,9}(?:[.-][A-Z0-9]{1,4}){0,2}|[0-9]{1,6}\\.[A-Z]{1,4})$.",
                "Read in capitals.",
                "A name the person writes may be read as its code.",
                "The request reader writes a value of it as its stock ticker symbol.",
                "Called companies when there are several.");
        assertThat(says(FINANCE, "KIND", "shares")).containsExactly(
                "A whole or decimal number, with at most 9 digits before the point.",
                "Called numbers of shares when there are several.");
        assertThat(says(FINANCE, "KIND", "email-address")).containsExactly(
                "An email address.",
                "Words that mean the person themself: me, myself.",
                "Called email addresses when there are several.");
    }

    @Test
    @DisplayName("Kinds: the types their values are told apart by, each with how it begins (build order step 113)")
    void types() {
        assertThat(says(new PackFiles().find("support").orElseThrow(), "KIND", "record")).containsExactly(
                "Written to match the pattern ^(?:T|ORD|PAY|SUB|C)-[0-9]{4,8}$.",
                "Read in capitals.",
                "The request reader writes a value of it as its ticket, order, payment, subscription or customer "
                        + "number.",
                "Its values are told apart by how they begin: customer (C-), order (ORD-), payment (PAY-), "
                        + "subscription (SUB-), ticket (T-).",
                "Called support records when there are several.");
    }

    @Test
    @DisplayName("Actions: what they do, the ways an order goes and the words that ask for a send or don't")
    void actions() {
        assertThat(says(FINANCE, "ACTION", "look-up")).containsExactly("Only reads.");
        assertThat(says(FINANCE, "ACTION", "order")).containsExactly("Changes something.",
                "Goes one of these ways, told apart by these words: BUY (buy, buying, purchase, purchasing); "
                        + "SELL (sell, selling).");
        List<String> send = says(FINANCE, "ACTION", "send");
        assertThat(send).hasSize(3);
        assertThat(send.get(0)).isEqualTo("Sends something out.");
        assertThat(send.get(1)).startsWith("Words that ask for it: email, emails, emailed, emailing, e-mail,")
                .endsWith("forwarded, forwarding.");
        assertThat(send.get(2)).isEqualTo("Words that don't: share me, give me, tell me, show me.");
    }

    @Test
    @DisplayName("Request forms: the part, the action by its title, each value kept and how, and what opens it")
    void forms() {
        List<String> research = says(FINANCE, "FORM", "research");
        assertThat(research).hasSize(5);
        assertThat(research.get(0)).isEqualTo("The part of a request that reads, through the action Look up "
                + "companies.");
        assertThat(research.get(1)).isEqualTo("It keeps the target, a company, as the request names it (at most 10). A "
                + "plan's card calls it \"Companies\".");
        assertThat(research.get(2)).startsWith("Words that let it reach values the request doesn't name: versus, vs,");
        assertThat(research.get(3)).isEqualTo("So does \"other\" followed within 2 words by one of: makers, "
                + "manufacturers, companies, firms, stocks, players, brands, names.");
        // Build order step 86: the words that ask for data about no one company.
        assertThat(research.get(4)).isEqualTo("Words that ask for data about no one value: movers, gainers, losers, "
                + "most active, markets, stock market, whole market, overall market, broader market, broad market, "
                + "market-wide, sector, sectors, index, indices, indexes.");
        assertThat(says(FINANCE, "FORM", "send")).containsExactly(
                "The part of a request that sends something out, through the action Send a report.",
                "It keeps the recipient, an email address, exactly as typed. A plan's card calls it \"Send to\".");
        assertThat(says(SUPPORT, "FORM", "refund")).contains("It keeps the amount, a sum of money, no more than asked.");
        // Build order step 84: the value a change sets and the group a send tells.
        assertThat(says(AIRLINE, "FORM", "gate-change")).containsExactly(
                "The part of a request that changes something, through the action Move a flight to another gate.",
                "It keeps the target, a flight, as the request names it.",
                "It keeps the new value, a gate, exactly as asked.");
        assertThat(says(AIRLINE, "FORM", "crew-notice")).containsExactly(
                "The part of a request that sends something out, through the action Tell a group about a flight.",
                "It keeps the target, a flight, as the request names it.",
                "It keeps the audience, a group told about a flight, as the request names it.");
    }

    @Test
    @DisplayName("Wording, limits, approvals and relations")
    void theRest() {
        assertThat(says(FINANCE, "WORDING", "open-room")).containsExactly(
                "Reads: a request can ask to add at most {limit} companies you didn't name, and this step would go "
                        + "past that",
                "When the number is one: a request can ask to add only one company you didn't name, and this step "
                        + "would go past that");
        assertThat(says(FINANCE, "WORDING", "card-change-to-confirm")).containsExactly("Reads: Confirm this order");
        assertThat(says(FINANCE, "LIMIT", "read-request-lifetime")).containsExactly("At most 15 minutes.");
        assertThat(says(FINANCE, "APPROVAL", "send")).containsExactly(
                "Send a report: the person is asked every time, and the step waits up to 10 minutes for their answer.");
        assertThat(says(SUPPORT, "RELATION", "found-tickets")).containsExactly(
                "What helpdesk_find_tickets returns in its field ticket_id counts as a ticket the request may use.");
    }

    @Test
    @DisplayName("A limit of 1 reads in the singular: the gateway's own units, and each kind's from its title (step 62)")
    void oneOfAUnit() {
        Map<String, String> kinds = Map.of("companies", "A company", "email addresses", "An email address",
                "customers' email addresses", "A customer's email address", "pnr codes", "A PNR code",
                "tickets", "Ticket", "fares", "An  ");
        assertThat(PackSays.one("minutes", kinds)).isEqualTo("minute");
        assertThat(PackSays.one("calls", kinds)).isEqualTo("call");
        assertThat(PackSays.one("values", kinds)).isEqualTo("value");
        assertThat(PackSays.one("companies", kinds)).isEqualTo("company");
        assertThat(PackSays.one("email addresses", kinds)).isEqualTo("email address");
        assertThat(PackSays.one("customers' email addresses", kinds)).isEqualTo("customer's email address");
        assertThat(PackSays.one("pnr codes", kinds)).as("an initialism keeps its capitals").isEqualTo("PNR code");
        assertThat(PackSays.one("tickets", kinds)).as("a title that doesn't name one value").isEqualTo("value");
        assertThat(PackSays.one("fares", kinds)).isEqualTo("value");
        assertThat(PackSays.one("flights", kinds)).as("no such kind").isEqualTo("value");
        assertThat(PackSays.one("flights", null)).isEqualTo("value");
        assertThat(PackSays.one(null, kinds)).isNull();

        assertThat(PackSays.lines(PackSection.LIMIT, "{\"value\":1,\"unit\":\"companies\"}", Map.of(), kinds))
                .containsExactly("At most 1 company.");
        assertThat(PackSays.lines(PackSection.LIMIT, "{\"value\":3,\"unit\":\"companies\"}", Map.of(), kinds))
                .containsExactly("At most 3 companies.");
        assertThat(PackSays.lines(PackSection.LIMIT, "{\"value\":1,\"unit\":\"minutes\"}", Map.of(), kinds))
                .containsExactly("At most 1 minute.");
        assertThat(PackSays.lines(PackSection.LIMIT, "{\"value\":11,\"unit\":\"minutes\"}", Map.of(), kinds))
                .containsExactly("At most 11 minutes.");
        assertThat(PackSays.lines(PackSection.LIMIT, "{\"value\":1,\"unit\":\"companies\"}", Map.of()))
                .as("without the door's kinds").containsExactly("At most 1 value.");
    }

    @Test
    @DisplayName("An item whose content can't be read says so instead of failing the page")
    void unreadable() {
        assertThat(PackSays.lines(PackSection.KIND, "{not json", Map.of())).containsExactly(
                "Its content can't be read.");
        assertThat(PackSays.lines(PackSection.FORM, "{\"part\":\"read\",\"action\":\"gone\"}", Map.of()))
                .containsExactly("The part of a request that reads, through the action gone.");
    }

    @Test
    @DisplayName("Build order step 75: a suggestion says the message it fills in, its note, and that sent word for word "
            + "it counts as typed")
    void suggestions() {
        assertThat(says(FINANCE, "SUGGESTION", "research-one")).containsExactly(
                "Fills in: Research AAPL: latest price, key financials and recent news",
                "Under its title: Reads data on one company",
                "Number 1 in the list of suggestions.",
                "Sent word for word, it counts as typed.");
        assertThat(PackSays.lines(PackSection.SUGGESTION, "{\"text\":\"Show me T-1001\"}", Map.of()))
                .containsExactly("Fills in: Show me T-1001", "Sent word for word, it counts as typed.");
    }
}
