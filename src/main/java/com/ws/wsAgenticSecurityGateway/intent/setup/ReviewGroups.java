package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

/**
 * Groups of drafts an admin can approve together with one reason (build order step 42): tools the drafter is fairly
 * sure only read, with nothing to answer, that look alike in every way their checks read. Onboarding a server with a
 * hundred tools becomes a handful of groups instead of a hundred reviews, and the admin still sees each member.
 *
 * <p>Only reads are grouped. A change, a send, a handover, a draft with a flag or a question, one with a caution about
 * what the tool declares, and one for a label that was retired or never approved are always reviewed on their own; a
 * draft the drafter is sure of is approved with others as before (build order step 37). Each member is still approved
 * with every check of a single approval, so a group never approves a loosening or anything waiting for a second admin.
 *
 * <p>Two drafts share a group when they agree on whether the answer may carry outside content, whether the tool names
 * what it reads and whether that is a list, and the set of signals behind the draft (what each says), leaving out the
 * inputs' roles and values the drafter found. The group's id is a short hash of that, so it stays the same for the same
 * kind of tool until the drafts change.
 */
public final class ReviewGroups {

    /** A group with fewer members than this isn't shown as a group. */
    public static final int MIN_MEMBERS = 2;

    private static final ObjectMapper JSON = new ObjectMapper();
    /** Signals left out of the group's key: what each input holds, and values the drafter found in the text. */
    private static final Set<String> NOT_KEYED = Set.of("ROLE", "FOUND");

    private ReviewGroups() {
    }

    /** A group: its id, its title in plain words, and the key it was made from. */
    public record Group(String id, String title, String key) {
    }

    /** The group this draft can be approved with, or null when it is reviewed on its own. */
    public static Group of(IntentLabelDraftEntity d) {
        if (skip(d) != null) {
            return null;
        }
        Set<String> signals = signals(d.getEvidenceJson());
        if (signals == null || signals.stream().anyMatch(s -> s.startsWith("CAUTION:"))) {
            return null;
        }
        String target = d.getTargetArg() == null ? "none" : d.isTargetIsList() ? "list" : "one";
        String key = "v1|READ|outside=" + d.isOutsideContent() + "|target=" + target + "|" + String.join(",", signals);
        return new Group(Pins.s256(key).substring(0, 16), title(d.isOutsideContent(), target, signals), key);
    }

    /** Why a draft can't be in a group, as far as the draft alone says, in plain words; null when it can. */
    static String skip(IntentLabelDraftEntity d) {
        if (!IntentLabelDraftEntity.OPEN.equals(d.getStatus())) {
            return "It was reviewed already.";
        }
        if ("SKILL".equals(d.getKind())) {
            return "Work handed to another agent is never approved together with others. Review it on its own.";
        }
        if (!"TOOL".equals(d.getKind())) {
            return "Only tools are approved together with others. Review it on its own."; // build order step 85
        }
        if (!"MEDIUM".equals(d.getConfidence())) {
            return "Only tools the gateway is fairly sure of, but not sure, are grouped. Review it on its own.";
        }
        if (!ToolEffect.READ.name().equals(d.getEffect())) {
            return "Only tools that only read can be approved together. Review it on its own.";
        }
        if (d.getFlags() != null && !d.getFlags().isBlank()) {
            return "It may move money, delete, change privileges or reach people. Review it on its own.";
        }
        if (d.getQuestionCount() > 0) {
            return "It has questions to answer. Review it on its own.";
        }
        if (SetupService.INPUTS.equals(d.getWhy())) {
            return SetupReviewService.INPUTS_ON_ITS_OWN;
        }
        if (!SetupService.NEW.equals(d.getWhy()) && !SetupService.CHANGED.equals(d.getWhy())) {
            return "Its label was retired or never approved. Review it on its own.";
        }
        return null;
    }

    /** Each signal as SIGNAL:SAYS, sorted, without roles and found values; null when the evidence can't be read. */
    static Set<String> signals(String evidenceJson) {
        if (evidenceJson == null || evidenceJson.isBlank()) {
            return new TreeSet<>();
        }
        try {
            JsonNode rows = JSON.readTree(evidenceJson);
            if (!rows.isArray()) {
                return null;
            }
            Set<String> out = new TreeSet<>();
            for (JsonNode row : rows) {
                String signal = row.path("signal").asText("");
                String says = row.path("says").asText("");
                if (signal.isEmpty() || NOT_KEYED.contains(signal)) {
                    continue;
                }
                out.add(signal + ":" + says);
            }
            return out;
        } catch (Exception e) {
            return null;
        }
    }

    /** The group's title: what its tools do and the signals behind them, in plain words. */
    static String title(boolean outside, String target, Set<String> signals) {
        StringBuilder t = new StringBuilder("Reads ");
        t.append(switch (target) {
            case "one" -> "one named item";
            case "list" -> "a list of named items";
            default -> "without naming an item";
        });
        if (outside) {
            t.append(", answer may carry outside content");
        }
        List<String> said = new ArrayList<>();
        for (String s : signals) {
            said.add(words(s));
        }
        if (!said.isEmpty()) {
            t.append(". Signals: ").append(String.join(", ", said));
        }
        return t.append('.').toString();
    }

    private static String words(String signal) {
        return switch (signal) {
            case "VERB:READ" -> "a reading verb";
            case "HINT:READ" -> "the server's read-only hint";
            case "OUTSIDE:OUTSIDE" -> "the server says it reaches outside systems";
            case "WORD:OUTSIDE" -> "words about outside content";
            case "WORD:MONEY" -> "mentions money";
            case "WORD:DELETE" -> "mentions deleting";
            case "WORD:PRIVILEGE" -> "mentions privileges";
            case "WORD:CONTACT" -> "mentions contact details";
            default -> signal.toLowerCase(Locale.ROOT).replace(':', ' ').replace('_', ' ');
        };
    }
}
