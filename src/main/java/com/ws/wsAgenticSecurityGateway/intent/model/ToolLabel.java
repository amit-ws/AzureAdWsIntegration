package com.ws.wsAgenticSecurityGateway.intent.model;

import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The label of one tool or skill: what it does, and which of its inputs say what it acts on.
 *
 * <p>A label never holds a value (no target, no recipient). It names the <em>argument</em> that carries each role,
 * so the same label works for every request: at run time the value is read from the live call and compared with the
 * person's task. Roles are generic on purpose ({@code target}, {@code quantity}, {@code recipient}); {@code side} is
 * the direction of a change (one of the directions the door's config pack names).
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
        String note) {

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
        List<String> out = new ArrayList<>(4);
        for (String arg : new String[]{targetArg, sideArg, quantityArg, recipientArg}) {
            if (arg != null) {
                out.add(arg);
            }
        }
        return List.copyOf(out);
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
