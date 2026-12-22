package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.InputSchemas;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.ScopeSet;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What a label must meet before an admin approves it on the Intent setup page (build order step 37), in plain words
 * for the person approving. The rules are a config pack's (LabelPack checks the same, and a test keeps the two in
 * step), except that an admin may mark a change low risk, and every input a label names must be one of the tool's own
 * inputs. Also says where a label is looser than another one, in the same words the page uses. Plain code, no state.
 */
public final class ReviewRules {

    private ReviewRules() {
    }

    /** The longest note a label may carry. */
    static final int MAX_NOTE = 300;

    /**
     * A label as an admin approves it: what the checks read, its risk tier and an optional note.
     *
     * @param effect         what it does: read, change (WRITE), send, or for a skill hand work to another agent
     * @param targetArg      the input naming what a call acts on, or null
     * @param targetIsList   true when that input holds a comma-separated list
     * @param actionArg      the input saying which way a change goes, or null
     * @param quantityArg    the input with the amount of a change, or null
     * @param recipientArg   the input naming who or where a send goes, or null
     * @param outsideContent true when the result may carry text someone else wrote
     * @param riskTier       none for a read, low, medium or high for a change or a handover, high for a send
     * @param note           a note for people, or null
     * @param inputs         build order step 83: what the tool's other inputs are for, as the draft proposed them
     * @param pinned         the one value of each pinned input
     * @param scopes         build order step 84: the values each scope input may take with no question
     */
    public record Proposed(ToolEffect effect, String targetArg, boolean targetIsList, String actionArg,
                           String quantityArg, String recipientArg, boolean outsideContent, LabelRiskTier riskTier,
                           String note, Map<String, LabelRole> inputs, Map<String, String> pinned,
                           Map<String, ScopeSet> scopes) {

        /** A proposal that gives the tool's other inputs no roles. */
        public Proposed(ToolEffect effect, String targetArg, boolean targetIsList, String actionArg,
                        String quantityArg, String recipientArg, boolean outsideContent, LabelRiskTier riskTier,
                        String note) {
            this(effect, targetArg, targetIsList, actionArg, quantityArg, recipientArg, outsideContent, riskTier, note,
                    Map.of(), Map.of(), Map.of());
        }

        /** A proposal with these roles and fixed values, and no approved values for its scope inputs. */
        public Proposed(ToolEffect effect, String targetArg, boolean targetIsList, String actionArg,
                        String quantityArg, String recipientArg, boolean outsideContent, LabelRiskTier riskTier,
                        String note, Map<String, LabelRole> inputs, Map<String, String> pinned) {
            this(effect, targetArg, targetIsList, actionArg, quantityArg, recipientArg, outsideContent, riskTier, note,
                    inputs, pinned, Map.of());
        }

        /** This proposal with these roles for the tool's other inputs, keeping its scope values. */
        public Proposed withInputs(Map<String, LabelRole> roles, Map<String, String> fixed) {
            return withInputs(roles, fixed, scopes);
        }

        /** This proposal with these roles for the tool's other inputs and these values for its scope inputs. */
        public Proposed withInputs(Map<String, LabelRole> roles, Map<String, String> fixed,
                                   Map<String, ScopeSet> sets) {
            return new Proposed(effect, targetArg, targetIsList, actionArg, quantityArg, recipientArg, outsideContent,
                    riskTier, note, roles, fixed, sets);
        }

        public Proposed {
            targetArg = blankToNull(targetArg);
            actionArg = blankToNull(actionArg);
            quantityArg = blankToNull(quantityArg);
            recipientArg = blankToNull(recipientArg);
            note = blankToNull(note);
            inputs = inputs == null ? Map.of() : Map.copyOf(inputs);
            pinned = pinned == null ? Map.of() : Map.copyOf(pinned);
            Map<String, ScopeSet> sets = new LinkedHashMap<>();
            if (scopes != null) {
                scopes.forEach((input, set) -> {
                    if (input != null && set != null) {
                        sets.put(input, set);
                    }
                });
            }
            scopes = Map.copyOf(sets);
        }

        /** As the strictness check reads a draft. */
        LabelDraft asDraft() {
            return new LabelDraft(effect, targetArg, targetIsList, actionArg, quantityArg, recipientArg,
                    outsideContent, riskTier, null, null, null, null, null, null);
        }

        /** As a label of this kind, published under this name. */
        ToolLabel asLabel(CapabilityType type, String publishedName) {
            return new ToolLabel(type, publishedName, effect, targetArg, targetIsList, actionArg, quantityArg,
                    recipientArg, outsideContent, note, inputs, pinned, scopes);
        }
    }

    /**
     * The draft's own label, as an admin would approve it unchanged, with the note it starts with (build order step
     * 43: the note of its reference or of the label in force, so approving it as drafted never drops a note).
     */
    public static Proposed asDrafted(IntentLabelDraftEntity d) {
        return new Proposed(d.getEffect() == null ? null : ToolEffect.valueOf(d.getEffect()), d.getTargetArg(),
                d.isTargetIsList(), d.getActionArg(), d.getQuantityArg(), d.getRecipientArg(), d.isOutsideContent(),
                d.getRiskTier() == null ? null : LabelRiskTier.valueOf(d.getRiskTier()),
                d.getNote() == null || d.getNote().isBlank() ? null : d.getNote(), draftedRoles(d.getRolesJson()),
                Map.of(), draftedScopes(d.getRolesJson()));
    }

    /**
     * Build order step 84: the values a draft proposed for each scope input: those the label written for this exact
     * version approved (any value included), or else the values the tool's own schema lists for it (an enum), the only
     * ones the tool accepts. A scope input with neither gets none, so a call that gives it a value asks the person until
     * an admin approves some. Values that can't be read give none.
     */
    static Map<String, ScopeSet> draftedScopes(String rolesJson) {
        if (rolesJson == null || rolesJson.isBlank()) {
            return Map.of();
        }
        Map<String, ScopeSet> out = new LinkedHashMap<>();
        try {
            JsonNode roles = JSON.readTree(rolesJson);
            if (roles == null || !roles.isArray()) {
                return Map.of();
            }
            for (JsonNode r : roles) {
                String input = r.path("input").asText(null);
                JsonNode values = r.path("values");
                if (input != null && "SCOPE".equals(r.path("role").asText(null)) && r.path("any").asBoolean(false)) {
                    out.put(input, ScopeSet.ANY);
                    continue;
                }
                if (input == null || !"SCOPE".equals(r.path("role").asText(null)) || !values.isArray()
                        || values.isEmpty() || values.size() > ScopeSet.MOST_VALUES) {
                    continue;
                }
                List<String> kept = new ArrayList<>();
                boolean plain = true;
                for (JsonNode v : values) {
                    plain &= v.isTextual() && scopeValueOk(v.asText());
                    kept.add(v.asText());
                }
                if (plain) {
                    out.put(input, ScopeSet.of(kept));
                }
            }
        } catch (Exception e) {
            return Map.of();
        }
        return out;
    }

    /** Whether a scope value is plain text a set may hold: 1 to {@link ScopeSet#MOST_CHARS} characters, no control. */
    static boolean scopeValueOk(String v) {
        return v != null && !v.isBlank() && v.strip().length() <= ScopeSet.MOST_CHARS
                && v.chars().noneMatch(Character::isISOControl);
    }

    /**
     * Build order step 84: every reason the values given for a label's scope inputs can't be approved, in plain words.
     * Values only for an input whose role is a scope; each set lists 1 to {@link ScopeSet#MOST_VALUES} values of plain
     * text, or takes any value and lists none.
     */
    static List<String> scopeProblems(Map<String, LabelRole> inputs, Map<String, ScopeSet> scopes) {
        List<String> out = new ArrayList<>();
        if (scopes == null) {
            return out;
        }
        for (Map.Entry<String, ScopeSet> e : new java.util.TreeMap<>(scopes).entrySet()) {
            String input = e.getKey();
            ScopeSet set = e.getValue();
            if (inputs == null || inputs.get(input) != LabelRole.SCOPE) {
                out.add("Values can be approved only for an input that sets a scope: '" + input + "' doesn't.");
            } else if (set.any() && !set.values().isEmpty()) {
                out.add("The scope of '" + input + "' takes any value, so it lists none.");
            } else if (set.empty()) {
                out.add("List at least one value for the scope of '" + input + "', or approve any value.");
            } else if (set.values().size() > ScopeSet.MOST_VALUES) {
                out.add("The scope of '" + input + "' can list at most " + ScopeSet.MOST_VALUES + " values.");
            } else if (!set.values().stream().allMatch(ReviewRules::scopeValueOk)) {
                out.add("Each value of the scope of '" + input + "' is plain text of 1 to " + ScopeSet.MOST_CHARS
                        + " characters.");
            }
        }
        return out;
    }

    /**
     * Build order step 83: the roles a draft proposed for the tool's inputs, as a label keeps them: a format input
     * counts as one that doesn't change what a call does; an input the drafter found no role for gets none, so a call
     * that uses it asks the person. Only the drafter's own roles are taken: fixing an input to one value or ruling it
     * out is a person's decision, never a draft's. Roles that can't be read give none (the stricter answer).
     */
    static Map<String, LabelRole> draftedRoles(String rolesJson) {
        if (rolesJson == null || rolesJson.isBlank()) {
            return Map.of();
        }
        Map<String, LabelRole> out = new LinkedHashMap<>();
        try {
            JsonNode roles = JSON.readTree(rolesJson);
            if (roles == null || !roles.isArray()) {
                return Map.of();
            }
            for (JsonNode r : roles) {
                String input = r.path("input").asText(null);
                String role = r.path("role").asText(null);
                if (input == null || role == null || !r.path("role").isTextual()) {
                    continue;
                }
                LabelRole kept = drafted(role);
                if (kept != null) {
                    out.put(input, kept);
                }
            }
        } catch (Exception e) {
            return Map.of();
        }
        return out;
    }

    /** A role the drafter proposes, as a label keeps it; null for any other word. */
    private static LabelRole drafted(String role) {
        for (LabelDraft.Role r : LabelDraft.Role.values()) {
            if (r.name().equals(role)) {
                return r == LabelDraft.Role.FORMAT ? LabelRole.IGNORABLE : LabelRole.valueOf(r.name());
            }
        }
        return null;
    }

    /**
     * Every reason this label can't be approved for a tool, skill, prompt, resource or address template with these
     * inputs, in plain words; empty when it can be.
     */
    public static List<String> problems(CapabilityType type, Proposed p, Set<String> inputs) {
        List<String> out = new ArrayList<>();
        boolean reads = readsOnly(type);
        if (reads && p.effect() != null && p.effect() != ToolEffect.READ) {
            // Build order step 85: a prompt or resource can only be fetched or read.
            out.add(capitalized(withArticle(kindWord(type))) + " only reads: choose reads only.");
        }
        if (p.effect() == null && reads) {
            out.add("Choose what it does: " + withArticle(kindWord(type)) + " only reads.");
        } else if (p.effect() == null) {
            out.add(type == CapabilityType.SKILL
                    ? "Choose what it does: reads only, changes something, sends something, or hands work to another "
                    + "agent."
                    : "Choose what it does: reads only, changes something, or sends something.");
        }
        if (p.riskTier() == null) {
            out.add("Choose its risk.");
        } else if (p.effect() != null) {
            switch (p.effect()) {
                case READ -> {
                    if (p.riskTier() != LabelRiskTier.NONE) {
                        out.add(capitalized(withArticle(reads ? kindWord(type) : "tool")) + " that only reads has no "
                                + "risk: choose None.");
                    }
                }
                case WRITE -> {
                    if (p.riskTier() == LabelRiskTier.NONE) {
                        out.add("A tool that changes something has a risk: choose low, medium or high.");
                    }
                }
                case SEND -> {
                    if (p.riskTier() != LabelRiskTier.HIGH) {
                        out.add("A tool that sends something is high risk.");
                    }
                }
                case HANDOVER -> {
                    if (p.riskTier() == LabelRiskTier.NONE) {
                        out.add("Handing work to another agent has a risk: choose low, medium or high.");
                    }
                }
            }
        }
        if (p.effect() == ToolEffect.HANDOVER && type != CapabilityType.SKILL && !reads) {
            out.add("Only a skill can hand work to another agent.");
        }

        // Each input named is one of the tool's own, and plays one role.
        Set<String> used = new HashSet<>();
        Map<String, String> named = new LinkedHashMap<>();
        named.put("target", p.targetArg());
        named.put("action", p.actionArg());
        named.put("amount", p.quantityArg());
        named.put("recipient", p.recipientArg());
        for (String input : named.values()) {
            if (input == null) {
                continue;
            }
            if (inputs == null || !inputs.contains(input)) {
                out.add("'" + input + "' isn't one of its inputs.");
            } else if (!used.add(input)) {
                out.add("'" + input + "' can play only one role.");
            }
        }
        if (p.targetIsList() && p.targetArg() == null) {
            out.add("Choose the input it acts on before marking it as a list.");
        }

        // Roles must make sense for what it is and does.
        boolean anyRole = p.targetArg() != null || p.actionArg() != null || p.quantityArg() != null
                || p.recipientArg() != null || p.targetIsList();
        if (type == CapabilityType.SKILL) {
            if (anyRole) {
                out.add("A skill takes free text, so none of its inputs can have a role.");
            }
        } else if (reads) {
            if (p.actionArg() != null || p.quantityArg() != null || p.recipientArg() != null) {
                out.add(capitalized(withArticle(kindWord(type))) + " only reads, so it can name only the input it acts "
                        + "on.");
            }
        } else if (type == CapabilityType.TOOL && p.effect() != null) {
            switch (p.effect()) {
                case READ -> {
                    if (p.actionArg() != null || p.quantityArg() != null || p.recipientArg() != null) {
                        out.add("A tool that only reads can name only the input it acts on.");
                    }
                }
                case WRITE -> {
                    if (p.targetArg() == null) {
                        out.add("A tool that changes something must name the input it acts on.");
                    }
                    if (p.recipientArg() != null) {
                        out.add("A tool that changes something can't name who receives it: a tool that sends is "
                                + "a send.");
                    }
                }
                case SEND -> {
                    // Build order step 84: or a group its server picks for what it acts on ("the crew of AI 202").
                    if (p.recipientArg() == null && !(p.targetArg() != null
                            && p.inputs().containsValue(LabelRole.AUDIENCE))) {
                        out.add("A tool that sends something must name the input saying who receives it, or the "
                                + "input it acts on and the input naming the group its server tells.");
                    }
                    if (p.actionArg() != null || p.quantityArg() != null) {
                        out.add("A tool that sends something can't name which way or how much.");
                    }
                }
                case HANDOVER -> {
                    // said above: only a skill hands work over
                }
            }
        } else if (type != CapabilityType.TOOL) {
            out.add("Only tools, skills, prompts and resources get labels.");
        }

        out.addAll(scopeProblems(p.inputs(), p.scopes()));

        if (p.note() != null) {
            if (p.note().length() > MAX_NOTE) {
                out.add("Keep the note to " + MAX_NOTE + " characters.");
            } else if (p.note().chars().anyMatch(c -> Character.isISOControl(c) && c != '\n')) {
                out.add("The note can hold plain text and line breaks only.");
            }
        }
        return out;
    }

    /** Whether a label of this kind can only say "reads" (build order step 85): a prompt, resource or template. */
    static boolean readsOnly(CapabilityType type) {
        return type == CapabilityType.PROMPT || type == CapabilityType.RESOURCE
                || type == CapabilityType.RESOURCE_TEMPLATE;
    }

    /** What a kind is called on the page (build order step 85). */
    static String kindWord(CapabilityType type) {
        if (type == null) {
            return "step";
        }
        return switch (type) {
            case TOOL -> "tool";
            case SKILL -> "skill";
            case PROMPT -> "prompt";
            case RESOURCE -> "resource";
            case RESOURCE_TEMPLATE -> "address template";
        };
    }

    /** A kind's word with its article: "a prompt", "an address template". */
    static String withArticle(String word) {
        return (word != null && !word.isEmpty() && "aeiou".indexOf(word.charAt(0)) >= 0 ? "an " : "a ") + word;
    }

    private static String capitalized(String s) {
        return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    /** The words for each part where one label is looser than another, as the page shows them. */
    static final Map<String, String> LOOSER_WORDS = Map.of(
            "effect", "what it does",
            "outside content", "whether it brings in outside content",
            "risk", "its risk",
            "target", "the input it acts on",
            "list", "whether that input is a list",
            "action", "the input saying which way the change goes",
            "amount", "the input with the amount",
            "recipient", "the input naming who receives it",
            "inputs", "what its other inputs are for",
            "scope", "which values its scope inputs may take");

    /** The parts in words, joined: "its risk and the input it acts on". */
    static String words(List<String> parts) {
        List<String> w = new ArrayList<>();
        for (String p : parts) {
            w.add(LOOSER_WORDS.getOrDefault(p, p));
        }
        if (w.size() <= 1) {
            return w.isEmpty() ? "" : w.get(0);
        }
        return String.join(", ", w.subList(0, w.size() - 1)) + " and " + w.get(w.size() - 1);
    }

    /** One input a tool declares: its name and whether the tool requires it. */
    public record Input(String name, boolean required) {
    }

    /**
     * The inputs a tool declares, in its own order, from its kept definition (its input schema's properties); a
     * prompt's arguments and the parts of an address template, the same way (build order step 85); none for a skill,
     * which takes free text, for a plain resource, or for a definition that can't be read.
     */
    public static List<Input> inputs(String definitionText) {
        List<Input> out = new ArrayList<>();
        if (definitionText == null) {
            return out;
        }
        try {
            JsonNode schema = schemaOf(JSON.readTree(definitionText));
            JsonNode props = schema == null ? null : schema.get("properties");
            Set<String> required = new HashSet<>();
            JsonNode req = schema == null ? null : schema.get("required");
            if (req != null && req.isArray()) {
                req.forEach(r -> {
                    if (r.isTextual()) {
                        required.add(r.asText());
                    }
                });
            }
            if (props != null && props.isObject()) {
                props.fieldNames().forEachRemaining(n -> out.add(new Input(n, required.contains(n))));
            }
        } catch (Exception e) {
            return new ArrayList<>();
        }
        return out;
    }

    /**
     * A kept definition's inputs as an input schema (build order step 85): a tool's own; a prompt's arguments, each a
     * text input; an address template's parts, each a required text input; null for anything else.
     */
    static JsonNode schemaOf(JsonNode def) {
        if (def == null || !def.isObject()) {
            return null;
        }
        if (def.has("inputSchema")) {
            return def.get("inputSchema");
        }
        if (def.has("arguments")) {
            return InputSchemas.forPrompt(def.get("arguments"));
        }
        JsonNode template = def.get("uriTemplate");
        return template != null && template.isTextual() ? InputSchemas.forAddress(template.asText()) : null;
    }

    /** The names of the inputs a tool declares. */
    public static Set<String> inputNames(String definitionText) {
        Set<String> out = new LinkedHashSet<>();
        for (Input i : inputs(definitionText)) {
            out.add(i.name());
        }
        return out;
    }

    private static final ObjectMapper JSON = new ObjectMapper();

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }
}
