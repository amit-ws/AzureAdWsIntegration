package com.ws.wsAgenticSecurityGateway.intent.model;

import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;

/**
 * The label of one tool or skill: what it does, and which of its inputs say what it acts on.
 *
 * <p>A label never holds a value (no target, no recipient). It names the <em>argument</em> that carries each role,
 * so the same label works for every request: at run time the value is read from the live call and compared with the
 * person's task. Roles are generic on purpose ({@code target}, {@code quantity}, {@code recipient}); {@code side} is
 * the direction of a change (one of the directions the door's config pack names).
 *
 * <p>Since build order step 83 a label also says what each of the tool's other inputs is for ({@link #inputs}): a
 * call that gives a value to an input the label doesn't understand waits for the person, and a value its label doesn't
 * allow is refused ({@link #uncovered}, {@link #notAllowed}). Since build order step 84 the roles drive the checks: a
 * change's new value is checked with its own target, a send to an audience (a group its server picks for a target,
 * such as a flight's crew) with its target and the audience word the person typed, and a scope input passes only with
 * a value an admin approved for it ({@link #scopes}) or one the request named.
 *
 * <p>Labels are loaded and checked by {@code ToolLabelCatalog}; this record itself does no checking, so it can also
 * be built directly in tests.
 *
 * @param type          the kind of capability (TOOL or SKILL; prompts and resources are not labelled in the MVP)
 * @param name          the exact public name the gateway uses, e.g. {@code <server>_<tool>} or {@code <agent>.<skill>}
 * @param effect        read, write or send, or for a skill, hand work to another agent (handover)
 * @param targetArg     the argument naming what the call acts on, or null if it acts on no one thing
 * @param targetIsList  true when {@link #targetArg} holds a comma-separated list (every item is a target)
 * @param sideArg       the argument holding the direction of a change (writes only), or null
 * @param quantityArg   the argument holding the amount (writes only), or null
 * @param recipientArg  the argument holding who receives a send (sends only), or null
 * @param outsideContent true when the result carries content from outside (for example internet news), which may
 *                       contain instructions planted by someone else
 * @param note          for people: what the tool is and where the label's evidence came from
 * @param inputs        what each other input is for, by input name (build order step 83); the inputs above are left
 *                      out, since their checks say what they are for
 * @param pinned        for each {@link LabelRole#PINNED} input, the one value a call may give it
 * @param scopes        for each {@link LabelRole#SCOPE} input, the values a call may give it with no question (build
 *                      order step 84); a scope input with none asks whenever a call gives it a value the request
 *                      didn't name
 */
public record ToolLabel(
        CapabilityType type,
        String name,
        ToolEffect effect,
        String targetArg,
        boolean targetIsList,
        String sideArg,
        String quantityArg,
        String recipientArg,
        boolean outsideContent,
        String note,
        Map<String, LabelRole> inputs,
        Map<String, String> pinned,
        Map<String, ScopeSet> scopes) {

    /**
     * Keeps the roles in input-name order, without the inputs the label's own checks read (their checks say what they
     * are for), blank names or missing roles; a fixed value only for an input whose role is {@link LabelRole#PINNED};
     * approved values only for an input whose role is {@link LabelRole#SCOPE}, and only a set that allows a value.
     */
    public ToolLabel {
        List<String> checks = checkedOf(targetArg, sideArg, quantityArg, recipientArg);
        TreeMap<String, LabelRole> roles = new TreeMap<>();
        if (inputs != null) {
            inputs.forEach((input, role) -> {
                if (input != null && !input.isBlank() && role != null && !checks.contains(input)) {
                    roles.put(input, role);
                }
            });
        }
        TreeMap<String, String> fixed = new TreeMap<>();
        if (pinned != null) {
            pinned.forEach((input, value) -> {
                if (value != null && roles.get(input) == LabelRole.PINNED) {
                    fixed.put(input, value);
                }
            });
        }
        TreeMap<String, ScopeSet> sets = new TreeMap<>();
        if (scopes != null) {
            scopes.forEach((input, set) -> {
                if (set != null && !set.empty() && roles.get(input) == LabelRole.SCOPE) {
                    sets.put(input, set);
                }
            });
        }
        inputs = Collections.unmodifiableMap(roles);
        pinned = Collections.unmodifiableMap(fixed);
        scopes = Collections.unmodifiableMap(sets);
    }

    /** A label with these roles and fixed values, and no approved values for its scope inputs. */
    public ToolLabel(CapabilityType type, String name, ToolEffect effect, String targetArg, boolean targetIsList,
                     String actionArg, String quantityArg, String recipientArg, boolean outsideContent, String note,
                     Map<String, LabelRole> inputs, Map<String, String> pinned) {
        this(type, name, effect, targetArg, targetIsList, actionArg, quantityArg, recipientArg, outsideContent, note,
                inputs, pinned, Map.of());
    }

    /** A label that says nothing about the tool's other inputs. */
    public ToolLabel(CapabilityType type, String name, ToolEffect effect, String targetArg, boolean targetIsList,
                     String actionArg, String quantityArg, String recipientArg, boolean outsideContent, String note) {
        this(type, name, effect, targetArg, targetIsList, actionArg, quantityArg, recipientArg, outsideContent, note,
                Map.of(), Map.of(), Map.of());
    }

    /** This label with these roles for its other inputs, and no approved values for its scope inputs. */
    public ToolLabel withInputs(Map<String, LabelRole> roles, Map<String, String> fixed) {
        return withInputs(roles, fixed, Map.of());
    }

    /** This label with these roles for its other inputs and these approved values for its scope inputs. */
    public ToolLabel withInputs(Map<String, LabelRole> roles, Map<String, String> fixed,
                                Map<String, ScopeSet> sets) {
        return new ToolLabel(type, name, effect, targetArg, targetIsList, sideArg, quantityArg, recipientArg,
                outsideContent, note, roles, fixed, sets);
    }

    /**
     * What an input is for: the job of a check that reads it (what the call acts on, which way, how many, who
     * receives it), else the role the label gives it; null when the label says nothing about it.
     */
    public LabelRole role(String input) {
        if (input == null) {
            return null;
        }
        if (input.equals(targetArg)) {
            return LabelRole.TARGET;
        }
        if (input.equals(sideArg)) {
            return LabelRole.ACTION;
        }
        if (input.equals(quantityArg)) {
            return LabelRole.QUANTITY;
        }
        if (input.equals(recipientArg)) {
            return LabelRole.RECIPIENT;
        }
        return inputs.get(input);
    }

    /**
     * The inputs this call gives a value that the label doesn't understand (build order step 83, rule 45), in name
     * order, as {@link #uncovered(Map, Collection)} reads them for a request that names no scope.
     */
    public List<String> uncovered(Map<String, Object> arguments) {
        return uncovered(arguments, List.of());
    }

    /**
     * The inputs this call gives a value that the label doesn't understand (build order step 83, rule 45), in name
     * order: an input the label says nothing about, or one whose role no check reads (see {@link LabelRole}). An input
     * the call leaves out, or gives null, never counts: a tool that gains an optional input keeps working for the calls
     * that don't use it. Since build order step 84 a new value is read with its target by a change, and an audience
     * with its target by a send; a scope input is understood only with a value an admin approved for it ({@link
     * #scopes}) or one of the scopes the request named, as written.
     *
     * @param named the scopes the request named, as the person wrote them
     */
    public List<String> uncovered(Map<String, Object> arguments, Collection<String> named) {
        List<String> checks = labelledArguments();
        List<String> out = new ArrayList<>();
        for (String input : given(arguments)) {
            if (checks.contains(input)) {
                continue;
            }
            LabelRole role = inputs.get(input);
            boolean understood = role != null && (role.understoodAlone() || role == LabelRole.PINNED
                    || role == LabelRole.FORBIDDEN || readsWithTarget(role)
                    || role == LabelRole.SCOPE && scopeAllows(input, arguments.get(input), named));
            if (!understood) {
                out.add(input);
            }
        }
        return List.copyOf(out);
    }

    /**
     * Whether a check reads an input of this role with the call's target (build order step 84): a new value, by a
     * change that names what it acts on; an audience, by a send that names it.
     */
    public boolean readsWithTarget(LabelRole role) {
        return targetArg != null && (role == LabelRole.NEW_VALUE && effect == ToolEffect.WRITE
                || role == LabelRole.AUDIENCE && effect == ToolEffect.SEND);
    }

    /**
     * Whether a scope input may take this value with no question (build order step 84): one plain value that is one an
     * admin approved for it, or one of the scopes the request named, as written and trimmed.
     */
    public boolean scopeAllows(String input, Object value, Collection<String> named) {
        if (value == null || value instanceof Map<?, ?> || value instanceof Collection<?>
                || value instanceof Object[]) {
            return false;
        }
        String v = plainText(value);
        if (v.isEmpty()) {
            return false;
        }
        ScopeSet set = scopes.get(input);
        if (set != null && set.allows(v)) {
            return true;
        }
        if (named != null) {
            for (String n : named) {
                if (n != null && n.strip().equals(v)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * The scope inputs this call gives a value no admin approved for it and the request didn't name (build order step
     * 84), in name order: the uncovered inputs that set a scope, so a card can say why it asks.
     */
    public List<String> outsideScope(Map<String, Object> arguments, Collection<String> named) {
        List<String> out = new ArrayList<>();
        for (String input : uncovered(arguments, named)) {
            if (inputs.get(input) == LabelRole.SCOPE) {
                out.add(input);
            }
        }
        return List.copyOf(out);
    }

    /** The inputs the label gives this role, in name order. */
    public List<String> inputsWith(LabelRole role) {
        List<String> out = new ArrayList<>();
        inputs.forEach((input, r) -> {
            if (r == role) {
                out.add(input);
            }
        });
        return List.copyOf(out);
    }

    /** The value this call gives an input, as trimmed text; empty when it gives none or not one plain value. */
    public static Optional<String> plainValue(Map<String, Object> arguments, String input) {
        if (input == null || arguments == null) {
            return Optional.empty();
        }
        Object value = arguments.get(input);
        if (value == null || value instanceof Map<?, ?> || value instanceof Collection<?>
                || value instanceof Object[]) {
            return Optional.empty();
        }
        String s = plainText(value);
        return s.isEmpty() ? Optional.empty() : Optional.of(s);
    }

    /**
     * The inputs this call gives a value its label doesn't allow (build order step 83), in name order: any value in a
     * {@link LabelRole#FORBIDDEN} input, and a value other than the fixed one in a {@link LabelRole#PINNED} input
     * (compared as trimmed text, a decimal as plain text).
     */
    public List<String> notAllowed(Map<String, Object> arguments) {
        List<String> checks = labelledArguments();
        List<String> out = new ArrayList<>();
        for (String input : given(arguments)) {
            if (checks.contains(input)) {
                continue;
            }
            LabelRole role = inputs.get(input);
            if (role == LabelRole.FORBIDDEN || (role == LabelRole.PINNED
                    && !Objects.equals(plainText(arguments.get(input)), pinned.get(input) == null ? null
                    : pinned.get(input).trim()))) {
                out.add(input);
            }
        }
        return List.copyOf(out);
    }

    /** The inputs a call gives a value, in name order. */
    private static List<String> given(Map<String, Object> arguments) {
        if (arguments == null || arguments.isEmpty()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, Object> e : arguments.entrySet()) {
            if (e.getKey() != null && e.getValue() != null) {
                out.add(e.getKey());
            }
        }
        Collections.sort(out);
        return out;
    }

    /** The inputs the label's checks read, those named, in this order: target, action, quantity, recipient. */
    private static List<String> checkedOf(String target, String action, String quantity, String recipient) {
        List<String> out = new ArrayList<>(4);
        for (String arg : new String[]{target, action, quantity, recipient}) {
            if (arg != null) {
                out.add(arg);
            }
        }
        return List.copyOf(out);
    }

    /**
     * Every target this call names, as trimmed text, with empty items dropped.
     *
     * <ul>
     *   <li>A JSON array gives one target per element (whatever {@link #targetIsList} says).</li>
     *   <li>A list label splits text on commas, including the text of each array element, so one element can never
     *       hide several targets.</li>
     *   <li>A single-value label keeps text whole, so {@code "AAA,BBB"} stays one value and can never match a single
     *       task target by accident.</li>
     * </ul>
     * Returns an empty list when the label has no target argument or the call doesn't carry it.
     */
    public List<String> targets(Map<String, Object> arguments) {
        if (targetArg == null || arguments == null) {
            return List.of();
        }
        Object value = arguments.get(targetArg);
        if (value == null) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        if (value instanceof Collection<?> items) {
            for (Object item : items) {
                addItem(out, item);
            }
        } else {
            addItem(out, value);
        }
        return List.copyOf(out);
    }

    /**
     * Every argument name this label gives a role to (target, side, quantity, recipient, in that order). Lets a caller
     * check that the tool's own input schema really has these arguments: a label naming an argument the tool doesn't
     * have would silently find nothing, so such a label must be treated as broken.
     */
    public List<String> labelledArguments() {
        return checkedOf(targetArg, sideArg, quantityArg, recipientArg);
    }

    /**
     * The value of the label's action input (which way the change goes), trimmed; empty if the label names none or
     * the call has none. Named for its role, as the plan's labels v2 names roles.
     */
    public Optional<String> action(Map<String, Object> arguments) {
        return text(arguments, sideArg);
    }

    /**
     * The amount this call carries, as trimmed text (a decimal number is given as plain text with no exponent, so
     * {@code 0.0005} → {@code "0.0005"} and {@code 10.0} → {@code "10"}; compare amounts as numbers, not as text). Empty
     * if the label names none or the call has none.
     */
    public Optional<String> quantity(Map<String, Object> arguments) {
        return text(arguments, quantityArg);
    }

    /** Who receives this send, trimmed (may be the word {@code me}); empty if the label names none or the call has none. */
    public Optional<String> recipient(Map<String, Object> arguments) {
        return text(arguments, recipientArg);
    }

    private static Optional<String> text(Map<String, Object> arguments, String argument) {
        if (argument == null || arguments == null) {
            return Optional.empty();
        }
        Object value = arguments.get(argument);
        if (value == null) {
            return Optional.empty();
        }
        String s = plainText(value);
        return s.isEmpty() ? Optional.empty() : Optional.of(s);
    }

    /** One value or array element: split on commas for a list label, kept whole otherwise. */
    private void addItem(List<String> out, Object item) {
        if (targetIsList && item instanceof CharSequence text) {
            for (String part : text.toString().split(",", -1)) {
                addTrimmed(out, part);
            }
        } else {
            addTrimmed(out, item);
        }
    }

    private static void addTrimmed(List<String> out, Object item) {
        if (item == null) {
            return;
        }
        String s = item.toString().trim();
        if (!s.isEmpty()) {
            out.add(s);
        }
    }

    /**
     * A value as trimmed text; a double or float as plain decimal text, since Java writes 0.0005 as "5.0E-4" and 1e7 as
     * "1.0E7" (bounded by the type's range).
     */
    private static String plainText(Object value) {
        if ((value instanceof Double || value instanceof Float) && !Double.isNaN(((Number) value).doubleValue())
                && !Double.isInfinite(((Number) value).doubleValue())) {
            return new java.math.BigDecimal(value.toString()).stripTrailingZeros().toPlainString();
        }
        return value.toString().trim();
    }
}
