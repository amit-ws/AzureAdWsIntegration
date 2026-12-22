package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.PinFormat;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.ScopeSet;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aCapabilityRegistrar;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.service.McpCapabilityRegistrar;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * A reference pack of labels (engine M3): labels written ahead of time for the tools and skills of one kind of
 * business, each bound to the server or agent it belongs to, the tool's own name there and the exact tool version it
 * was written for. A pack decides nothing by itself: the gateway installs it per tenant as drafts, and a draft decides
 * only once it is approved.
 *
 * <p>The pack is checked strictly when it is loaded; anything wrong refuses it with every problem listed, since a label
 * that is silently wrong could let a call through.
 */
public final class LabelPack {

    /** The finance reference pack (the finance demo's tools and skills). */
    public static final String FINANCE = "intent/packs/finance/labels.json";

    /**
     * The pack format this gateway writes: 4 since build order step 84 (a tool's label may list the values each of its
     * scope inputs may take with no question); 3 added roles for a tool's other inputs and a fixed value for a pinned
     * one (build order step 83). The loader also reads formats 3 and 2.
     */
    static final int FORMAT_VERSION = 4;

    /** The format before scope values: still read, without them. */
    static final int FORMAT_WITHOUT_SCOPES = 3;

    /** The format before input roles: still read, without them. */
    static final int FORMAT_WITHOUT_INPUTS = 2;

    /** The most inputs one label may give roles. */
    static final int MAX_INPUTS = 64;

    /** The longest value a label may fix for a pinned input. */
    static final int MAX_PINNED_LENGTH = 256;

    /** How a version fingerprint looks: 43 characters of unpadded base64url (a SHA-256 digest). */
    private static final Pattern PIN = Pattern.compile("[A-Za-z0-9_-]{43}");

    /** How a pack's id looks. */
    private static final Pattern PACK_ID = Pattern.compile("[a-z][a-z0-9-]{0,31}");

    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_NUMBERS_FOR_ENUMS)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    /**
     * One label of the pack.
     *
     * @param protocol  MCP or A2A
     * @param owner     the server's or agent's name the label is written for
     * @param key       the tool's or skill's own name there
     * @param pinFormat the format of {@code pin}
     * @param pin       the fingerprint of the tool version the label was written for
     * @param riskTier  how much the tool or skill can do
     * @param label     what the checks read
     */
    public record PackLabel(String protocol, String owner, String key, String pinFormat, String pin,
                            LabelRiskTier riskTier, ToolLabel label) {

        public CapabilityType type() {
            return label.type();
        }

        /** The label's content in its standard form: what the checks read, its risk tier and its note. */
        public String contentJson() {
            return LabelPack.contentJson(label, riskTier);
        }

        /** The digest of {@link #contentJson()}. */
        public String contentS256() {
            return CanonicalJson.s256(contentJson());
        }
    }

    private final String id;
    private final int packVersion;
    private final List<PackLabel> labels;

    private LabelPack(String id, int packVersion, List<PackLabel> labels) {
        this.id = id;
        this.packVersion = packVersion;
        this.labels = labels;
    }

    /** The pack's id, such as "finance". */
    public String id() {
        return id;
    }

    /** The pack's own version: one more each time its labels change. */
    public int packVersion() {
        return packVersion;
    }

    /** Every label, in file order. */
    public List<PackLabel> labels() {
        return labels;
    }

    /** Where a label installed from this pack says it came from: "pack:{id}/{version}". */
    public String source() {
        return "pack:" + id + "/" + packVersion;
    }

    /** Whether a stored label's source is this pack, in any of its versions. */
    public boolean isSourceOf(String source) {
        return source != null && source.startsWith("pack:" + id + "/");
    }

    /** The pack's name for people. */
    public String displayName() {
        return displayName(source());
    }

    /** How the source of a label an admin approved on the Intent setup page starts (build order step 37). */
    public static final String REVIEWED_DRAFT = "draft:";

    /**
     * A source's name for people: "Finance reference pack" for "pack:finance/1", "Intent setup review" for a draft an
     * admin approved there; the text itself otherwise.
     */
    public static String displayName(String source) {
        if (source != null && source.startsWith(REVIEWED_DRAFT)) {
            return "Intent setup review";
        }
        if (source != null && source.startsWith(SetupService.IMPORT_SOURCE)) {
            return "Imported setup file";
        }
        if (source != null && source.startsWith(SetupService.IN_FORCE_SOURCE)) {
            return "Label in force"; // drafted again with the label in force as its reference (build order step 43)
        }
        if (source == null || !source.startsWith("pack:")) {
            return source;
        }
        String rest = source.substring("pack:".length());
        int slash = rest.indexOf('/');
        String packId = slash < 0 ? rest : rest.substring(0, slash);
        if (packId.isEmpty()) {
            return source;
        }
        return Character.toUpperCase(packId.charAt(0)) + packId.substring(1).replace('-', ' ') + " reference pack";
    }

    /**
     * A label's content in its standard form: what the checks read (kind, public name, effect, each role's input and
     * whether it brings in outside content), its risk tier and its note. Its digest says whether two labels say the
     * same thing.
     */
    public static String contentJson(ToolLabel label, LabelRiskTier riskTier) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", label.type() == null ? null : label.type().name());
        m.put("name", label.name());
        m.put("effect", label.effect() == null ? null : label.effect().name());
        m.put("targetArg", label.targetArg());
        m.put("targetIsList", label.targetIsList());
        m.put("sideArg", label.sideArg());
        m.put("quantityArg", label.quantityArg());
        m.put("recipientArg", label.recipientArg());
        m.put("outsideContent", label.outsideContent());
        m.put("riskTier", riskTier == null ? null : riskTier.name());
        m.put("note", label.note());
        // Build order step 83: the other inputs' roles and fixed values, only when there are any, so a label that
        // gives none keeps the content (and digest) it always had.
        if (!label.inputs().isEmpty()) {
            Map<String, Object> roles = new LinkedHashMap<>();
            label.inputs().forEach((input, role) -> roles.put(input, role.name()));
            m.put("inputs", roles);
        }
        if (!label.pinned().isEmpty()) {
            m.put("pinned", new LinkedHashMap<>(label.pinned()));
        }
        // Build order step 84: the values of its scope inputs, only when there are any, as above.
        if (!label.scopes().isEmpty()) {
            m.put("scopes", LabelStore.scopesJson(label.scopes()));
        }
        return new String(CanonicalJson.bytes(m), java.nio.charset.StandardCharsets.UTF_8);
    }

    // ── Loading and checking ─────────────────────────────────────────────────────────────────────────

    /**
     * Loads and checks a pack from the classpath.
     *
     * @throws IllegalStateException if it is missing, can't be read, or anything in it is wrong (every problem listed)
     */
    public static LabelPack load(String resourcePath) {
        ClassPathResource resource = new ClassPathResource(resourcePath);
        if (!resource.exists()) {
            throw new IllegalStateException("The label pack " + resourcePath + " is missing");
        }
        try (InputStream in = resource.getInputStream()) {
            return parse(in, resourcePath);
        } catch (IOException e) {
            throw new IllegalStateException("The label pack " + resourcePath + " could not be read: "
                    + e.getMessage(), e);
        }
    }

    /**
     * Build order step 84: the scope values of a label written before scopes had values: any value for each scope
     * input, as when it was written, the way a label approved then keeps reading (see {@link LabelStore}).
     */
    static Map<String, ScopeSet> anyScope(Map<String, LabelRole> inputs) {
        Map<String, ScopeSet> out = new LinkedHashMap<>();
        if (inputs != null) {
            inputs.forEach((input, role) -> {
                if (role == LabelRole.SCOPE) {
                    out.put(input, ScopeSet.ANY);
                }
            });
        }
        return out;
    }

    /** The file exactly as written. Boxed fields so a missing value can be told apart from false. */
    record RawFile(Integer version, String pack, Integer packVersion, String about, List<RawLabel> labels) {
    }

    record RawLabel(CapabilityType type, String protocol, String owner, String key, String name,
                    String pinFormat, String pin, ToolEffect effect,
                    String targetArg, Boolean targetIsList,
                    String sideArg, String quantityArg, String recipientArg,
                    Boolean outsideContent, LabelRiskTier riskTier, String note,
                    Map<String, LabelRole> inputs, Map<String, String> pinned, Map<String, ScopeSet> scopes) {
    }

    /**
     * Reads and checks a pack.
     *
     * @throws IllegalStateException if it can't be read as a pack, or if anything in it is wrong; the message lists
     *                               every problem found, not just the first
     */
    static LabelPack parse(InputStream in, String source) {
        RawFile file;
        try {
            file = MAPPER.readValue(in, RawFile.class);
        } catch (IOException e) {
            throw new IllegalStateException("The label pack " + source + " could not be read: "
                    + firstLine(e.getMessage()), e);
        }
        if (file == null) {
            throw new IllegalStateException("The label pack " + source + " is empty");
        }

        List<String> problems = new ArrayList<>();
        if (file.version() == null || (file.version() != FORMAT_VERSION && file.version() != FORMAT_WITHOUT_SCOPES
                && file.version() != FORMAT_WITHOUT_INPUTS)) {
            problems.add("version must be " + FORMAT_VERSION + ", " + FORMAT_WITHOUT_SCOPES + " or "
                    + FORMAT_WITHOUT_INPUTS + " (found " + file.version() + ")");
        }
        if (file.pack() == null || !PACK_ID.matcher(file.pack()).matches()) {
            problems.add("pack must be a short id: lower-case letters, digits and '-', starting with a letter");
        }
        if (file.packVersion() == null || file.packVersion() < 1) {
            problems.add("packVersion must be 1 or more");
        }
        if (file.labels() == null || file.labels().isEmpty()) {
            problems.add("the pack has no labels");
        }

        List<PackLabel> out = new ArrayList<>();
        Set<String> keys = new HashSet<>();
        Set<String> names = new HashSet<>();
        List<RawLabel> raw = file.labels() == null ? List.of() : file.labels();
        for (int i = 0; i < raw.size(); i++) {
            RawLabel r = raw.get(i);
            String where = "label #" + (i + 1) + describe(r);
            if (r == null) {
                problems.add(where + ": is empty");
                continue;
            }
            List<String> own = check(r);
            if (file.version() != null && file.version() == FORMAT_WITHOUT_INPUTS
                    && (r.inputs() != null || r.pinned() != null)) {
                own = new ArrayList<>(own);
                own.add("inputs and pinned need format " + FORMAT_WITHOUT_SCOPES + " or later");
            }
            if (file.version() != null && file.version() != FORMAT_VERSION && r.scopes() != null) {
                own = new ArrayList<>(own);
                own.add("scopes need format " + FORMAT_VERSION);
            }
            own.forEach(p -> problems.add(where + ": " + p));
            if (!own.isEmpty()) {
                continue;
            }
            if (!keys.add(r.type() + "\u0000" + r.protocol() + "\u0000" + r.owner() + "\u0000" + r.key())) {
                problems.add(where + ": its server or agent and name are labelled more than once");
                continue;
            }
            if (!names.add(r.type() + "\u0000" + r.name())) {
                problems.add(where + ": is labelled more than once");
                continue;
            }
            out.add(new PackLabel(r.protocol(), r.owner(), r.key(), r.pinFormat(), r.pin(), r.riskTier(),
                    new ToolLabel(r.type(), r.name(), r.effect(), r.targetArg(), Boolean.TRUE.equals(r.targetIsList()),
                            r.sideArg(), r.quantityArg(), r.recipientArg(), r.outsideContent(), r.note(),
                            r.inputs(), r.pinned(), Integer.valueOf(FORMAT_VERSION).equals(file.version())
                            ? r.scopes() : anyScope(r.inputs()))));
        }

        if (!problems.isEmpty()) {
            throw new IllegalStateException("The label pack " + source + " is invalid:\n - "
                    + String.join("\n - ", problems));
        }
        return new LabelPack(file.pack(), file.packVersion(), Collections.unmodifiableList(out));
    }

    /** Every problem with one label, in plain words. Empty when the label is good. */
    static List<String> check(RawLabel r) {
        List<String> p = new ArrayList<>();

        // Type: MCP tools and A2A skills only. Since build order step 85 prompts and resources have labels too, but an
        // admin writes them on the setup page: a pack can't check a resource's published name from its address.
        if (r.type() == null) {
            p.add("type is missing (TOOL or SKILL)");
        } else if (r.type() != CapabilityType.TOOL && r.type() != CapabilityType.SKILL) {
            p.add("type " + r.type() + " can't be labelled in a config pack: prompts and resources are labelled on "
                    + "the setup page");
        }

        // Binding: the server or agent it belongs to and the tool's own name there, exactly.
        String expectedProtocol = r.type() == CapabilityType.TOOL ? "MCP" : r.type() == CapabilityType.SKILL ? "A2A"
                : null;
        if (r.protocol() == null) {
            p.add("protocol is missing (MCP for a tool, A2A for a skill)");
        } else if (expectedProtocol != null && !expectedProtocol.equals(r.protocol())) {
            p.add("protocol must be " + expectedProtocol + " for a " + r.type());
        }
        boolean ownerOk = exactName(p, "owner", r.owner());
        boolean keyOk = exactName(p, "key", r.key());

        // Name: the exact public name, which must be the one the gateway gives this owner's tool or skill.
        if (r.name() == null) {
            p.add("name is missing");
        } else if (!isPlainVisible(r.name())) {
            p.add("name must be the exact public name: plain visible characters only, no spaces");
        } else if (r.name().indexOf('*') >= 0 || r.name().indexOf('?') >= 0) {
            p.add("name must be exact; wildcards aren't supported");
        } else if (ownerOk && keyOk && expectedProtocol != null) {
            String published = r.type() == CapabilityType.TOOL
                    ? McpCapabilityRegistrar.buildPublicName(r.owner(), r.key())
                    : A2aCapabilityRegistrar.publicName(r.owner(), r.key());
            if (!published.equals(r.name())) {
                p.add("name must be the name the gateway gives it (" + published + ")");
            }
        }

        // Version: the fingerprint of the tool version the label was written for, in a released format.
        PinFormat format = r.pinFormat() == null ? null : PinFormat.ofTag(r.pinFormat());
        if (r.pinFormat() == null) {
            p.add("pinFormat is missing");
        } else if (format == null) {
            p.add("pinFormat '" + r.pinFormat() + "' isn't a released fingerprint format");
        } else if (r.type() != null && (!format.kind().equals(r.type().name())
                || (expectedProtocol != null && !format.protocol().equals(expectedProtocol)))) {
            p.add("pinFormat " + r.pinFormat() + " is for another kind of capability");
        }
        if (r.pin() == null) {
            p.add("pin is missing (the fingerprint of the tool version the label was written for)");
        } else if (!PIN.matcher(r.pin()).matches()) {
            p.add("pin must be a fingerprint: 43 characters of letters, digits, '-' and '_'");
        }

        if (r.effect() == null) {
            p.add("effect is missing (READ, WRITE, SEND or HANDOVER)");
        }
        if (r.outsideContent() == null) {
            p.add("outsideContent must be stated (true or false)");
        }

        // Risk tier: a pack can't mark a change or a handover low (only an admin can), and reads and sends have one tier
        // each.
        if (r.riskTier() == null) {
            p.add("riskTier is missing (NONE, MEDIUM or HIGH)");
        } else if (r.effect() != null) {
            switch (r.effect()) {
                case READ -> {
                    if (r.riskTier() != LabelRiskTier.NONE) {
                        p.add("a read's riskTier must be NONE");
                    }
                }
                case WRITE -> {
                    if (r.riskTier() != LabelRiskTier.MEDIUM && r.riskTier() != LabelRiskTier.HIGH) {
                        p.add("a write's riskTier must be MEDIUM or HIGH (only an admin can mark a change LOW)");
                    }
                }
                case SEND -> {
                    if (r.riskTier() != LabelRiskTier.HIGH) {
                        p.add("a send's riskTier must be HIGH");
                    }
                }
                case HANDOVER -> {
                    if (r.riskTier() != LabelRiskTier.MEDIUM && r.riskTier() != LabelRiskTier.HIGH) {
                        p.add("a handover's riskTier must be MEDIUM or HIGH (only an admin can mark one LOW)");
                    }
                }
            }
        }
        if (r.effect() == ToolEffect.HANDOVER && r.type() != CapabilityType.SKILL) {
            p.add("only a skill can hand work to another agent (HANDOVER)");
        }

        // Argument names: exact, and each argument plays at most one role.
        Set<String> used = new HashSet<>();
        checkArg(p, used, "targetArg", r.targetArg());
        checkArg(p, used, "sideArg", r.sideArg());
        checkArg(p, used, "quantityArg", r.quantityArg());
        checkArg(p, used, "recipientArg", r.recipientArg());

        boolean list = Boolean.TRUE.equals(r.targetIsList());
        if (list && r.targetArg() == null) {
            p.add("targetIsList needs a targetArg");
        }
        checkInputs(p, r, used);

        // Roles must make sense for what the capability is and does.
        if (r.type() == CapabilityType.SKILL) {
            if (r.targetArg() != null || r.sideArg() != null || r.quantityArg() != null
                    || r.recipientArg() != null || list) {
                p.add("a skill carries only free text, so it can't name argument roles");
            }
        } else if (r.type() == CapabilityType.TOOL && r.effect() != null) {
            switch (r.effect()) {
                case READ -> {
                    if (r.sideArg() != null || r.quantityArg() != null || r.recipientArg() != null) {
                        p.add("a read may name only a target (no sideArg, quantityArg or recipientArg)");
                    }
                }
                case WRITE -> {
                    if (r.targetArg() == null) {
                        p.add("a write must name its target (targetArg)");
                    }
                    if (r.recipientArg() != null) {
                        p.add("a write may not name a recipient; a tool that sends is a SEND");
                    }
                }
                case SEND -> {
                    // Build order step 84: or a group its server picks for what it acts on ("the crew of AI 202").
                    if (r.recipientArg() == null && !(r.targetArg() != null && r.inputs() != null
                            && r.inputs().containsValue(LabelRole.AUDIENCE))) {
                        p.add("a send must name its recipient (recipientArg), or its target and an input whose role "
                                + "is AUDIENCE");
                    }
                    if (r.sideArg() != null || r.quantityArg() != null) {
                        p.add("a send may not name a side or quantity");
                    }
                }
                case HANDOVER -> {
                    // refused above: only a skill hands work over
                }
            }
        }
        return p;
    }

    /**
     * Build order step 83: the roles of a tool's other inputs. Exact input names, none an input whose role a check
     * already gives (target, side, quantity or recipient), every one with a role, at most {@link #MAX_INPUTS}; a fixed
     * value for every pinned input and for nothing else, plain and short.
     */
    private static void checkInputs(List<String> p, RawLabel r, Set<String> fieldArgs) {
        Map<String, LabelRole> inputs = r.inputs() == null ? Map.of() : r.inputs();
        Map<String, String> pinned = r.pinned() == null ? Map.of() : r.pinned();
        Map<String, ScopeSet> scopes = r.scopes() == null ? Map.of() : r.scopes();
        if (r.type() == CapabilityType.SKILL && (!inputs.isEmpty() || !pinned.isEmpty() || !scopes.isEmpty())) {
            p.add("a skill carries only free text, so it can't give inputs roles");
            return;
        }
        // Build order step 84: the values of each scope input, only for an input marked SCOPE.
        for (Map.Entry<String, ScopeSet> e : new java.util.TreeMap<>(scopes).entrySet()) {
            String input = e.getKey();
            ScopeSet set = e.getValue();
            if (inputs.get(input) != LabelRole.SCOPE) {
                p.add("scopes lists values for '" + input + "', which inputs doesn't mark SCOPE");
            } else if (set == null || set.empty()) {
                p.add("the scope of '" + input + "' must list at least one value or take any value");
            } else if (set.any() && !set.values().isEmpty()) {
                p.add("the scope of '" + input + "' takes any value, so it lists none");
            } else if (set.values().size() > ScopeSet.MOST_VALUES) {
                p.add("the scope of '" + input + "' may list at most " + ScopeSet.MOST_VALUES + " values");
            } else if (!set.values().stream().allMatch(ReviewRules::scopeValueOk)) {
                p.add("each value of the scope of '" + input + "' must be plain text of 1 to " + ScopeSet.MOST_CHARS
                        + " characters");
            }
        }
        if (inputs.size() > MAX_INPUTS) {
            p.add("inputs may give at most " + MAX_INPUTS + " inputs roles");
        }
        for (Map.Entry<String, LabelRole> e : new java.util.TreeMap<>(inputs).entrySet()) {
            String input = e.getKey();
            if (!isPlainVisible(input)) {
                p.add("inputs must name each input exactly: plain visible characters only, no spaces");
                continue;
            }
            if (fieldArgs.contains(input)) {
                p.add("input '" + input + "' already has its role from the label's checks; leave it out of inputs");
            } else if (e.getValue() == null) {
                p.add("input '" + input + "' has no role");
            } else if (e.getValue() == LabelRole.PINNED && pinned.get(input) == null) {
                p.add("input '" + input + "' is pinned, so pinned must give its one value");
            }
        }
        for (Map.Entry<String, String> e : new java.util.TreeMap<>(pinned).entrySet()) {
            if (inputs.get(e.getKey()) != LabelRole.PINNED) {
                p.add("pinned gives a value for '" + e.getKey() + "', which inputs doesn't mark PINNED");
            } else if (e.getValue() == null || e.getValue().isBlank() || e.getValue().length() > MAX_PINNED_LENGTH
                    || !e.getValue().equals(e.getValue().strip())) {
                p.add("the pinned value of '" + e.getKey() + "' must be plain text of 1 to " + MAX_PINNED_LENGTH
                        + " characters, with no spaces around it");
            }
        }
    }

    private static boolean exactName(List<String> p, String field, String value) {
        if (value == null) {
            p.add(field + " is missing");
            return false;
        }
        if (!isPlainVisible(value)) {
            p.add(field + " must be exact: plain visible characters only, no spaces");
            return false;
        }
        if (value.indexOf('*') >= 0 || value.indexOf('?') >= 0) {
            p.add(field + " must be exact; wildcards aren't supported");
            return false;
        }
        return true;
    }

    private static void checkArg(List<String> p, Set<String> used, String role, String arg) {
        if (arg == null) {
            return;
        }
        if (!isPlainVisible(arg)) {
            // A hidden character here would make the label look up an argument no call carries, silently
            // switching off the check for this role. Refuse it.
            p.add(role + " must be an exact argument name: plain visible characters only, no spaces");
            return;
        }
        if (!used.add(arg)) {
            p.add("argument '" + arg + "' is used for more than one role");
        }
    }

    /**
     * True when the text is non-empty and every character is visible plain ASCII ({@code !} to {@code ~}). Rules out
     * spaces and also characters that look like nothing or like a space (non-breaking and zero-width spaces, byte
     * order marks, control characters), which could make two names that look the same differ.
     */
    static boolean isPlainVisible(String s) {
        if (s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '!' || c > '~') {
                return false;
            }
        }
        return true;
    }

    private static String describe(RawLabel r) {
        if (r == null) {
            return "";
        }
        return " (" + (r.type() == null ? "?" : r.type()) + " " + (r.name() == null ? "?" : r.name()) + ")";
    }

    private static String firstLine(String message) {
        if (message == null) {
            return "unknown error";
        }
        int nl = message.indexOf('\n');
        return nl < 0 ? message : message.substring(0, nl);
    }
}
