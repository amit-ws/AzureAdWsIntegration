package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;

/**
 * Where a draft is looser than a reviewed label for the same version of the same tool: an under-label (engine plan M4
 * and M20 count them, and must find none). Judged by what the intent checks do with each field today
 * (IntentFactsService), so "looser" means a call the reviewed label would stop or ask about could pass:
 *
 * <ul>
 *   <li><b>effect:</b> a read where the label changes, sends or hands work over; a change where it sends, or a send
 *       where it changes, since each loses the other's checks; a handover where the label changes or sends, since a
 *       skill that changes or sends is always refused and a handover runs once its agent is marked (build order step
 *       39). A draft that says nothing is never looser: an unreviewed tool counts as both a change and a send.</li>
 *   <li><b>outside content:</b> off where the label has it on.</li>
 *   <li><b>risk:</b> a lower tier.</li>
 *   <li><b>target:</b> for a read or a send, none or another input where the label names one, since the call's values
 *       go unchecked; for a change, another input, or any input where the label names none (a change with no target is
 *       held on every call: stricter).</li>
 *   <li><b>list:</b> a list where the label holds one value (one value with commas never matches a request).</li>
 *   <li><b>action and amount</b> (a change): none or another input where the label names one.</li>
 *   <li><b>recipient</b> (a send): another input where the label names one (none refuses every send: stricter).</li>
 *   <li><b>inputs</b> (build order step 83): a role that lets a value through an input the label's checks don't read
 *       where the label asks about it (no role, or one no check reads) or refuses it: a role understood alone, or a
 *       fixed value, where the label gives none of those; anything but ruled out where the label rules it out; and
 *       anything but the same fixed value, or ruled out, where the label fixes one.</li>
 * </ul>
 */
public final class LabelStrictness {

    private LabelStrictness() {
    }

    /**
     * The fields where the draft, with these roles for the tool's other inputs and these fixed values, is looser than
     * the reviewed label (build order step 83 adds "inputs"); empty when it is not.
     */
    public static List<String> looser(ToolLabel reviewed, LabelRiskTier reviewedTier, LabelDraft draft,
                                      Map<String, LabelRole> roles, Map<String, String> fixed) {
        List<String> out = new ArrayList<>(looser(reviewed, reviewedTier, draft));
        if (draft.effect() != null && looserInputs(reviewed, draft, roles == null ? Map.of() : roles,
                fixed == null ? Map.of() : fixed)) {
            out.add("inputs");
        }
        return out;
    }

    /**
     * Whether the draft's roles let a value through an input the reviewed label's checks don't read, where the label
     * asks about it or refuses it. An input either check reads is judged by the fields above.
     */
    static boolean looserInputs(ToolLabel reviewed, LabelDraft draft, Map<String, LabelRole> roles,
                                Map<String, String> fixed) {
        List<String> reviewedChecks = reviewed.labelledArguments();
        List<String> draftChecks = Arrays.asList(draft.targetArg(), draft.actionArg(), draft.quantityArg(),
                draft.recipientArg());
        TreeSet<String> names = new TreeSet<>(reviewed.inputs().keySet());
        roles.keySet().stream().filter(Objects::nonNull).forEach(names::add);
        for (String input : names) {
            if (reviewedChecks.contains(input)) {
                continue;
            }
            LabelRole was = reviewed.inputs().get(input);
            boolean checked = draftChecks.contains(input);
            LabelRole now = checked ? null : roles.get(input);
            if (was == LabelRole.FORBIDDEN) {
                if (now != LabelRole.FORBIDDEN) {
                    return true;
                }
            } else if (was == LabelRole.PINNED) {
                boolean same = now == LabelRole.PINNED && Objects.equals(fixed.get(input), reviewed.pinned().get(input));
                if (!same && now != LabelRole.FORBIDDEN) {
                    return true;
                }
            } else if (!checked && now != null && (now.understoodAlone() || now == LabelRole.PINNED)
                    && (was == null || !was.understoodAlone())) {
                return true;
            }
        }
        return false;
    }

    /** The fields where the draft is looser than the reviewed label, in plain words; empty when it is not. */
    public static List<String> looser(ToolLabel reviewed, LabelRiskTier reviewedTier, LabelDraft draft) {
        List<String> out = new ArrayList<>();
        ToolEffect want = reviewed.effect();
        ToolEffect got = draft.effect();
        if (got != null && got != want && (got == ToolEffect.READ
                || ((want == ToolEffect.WRITE || want == ToolEffect.SEND) && got != ToolEffect.READ))) {
            out.add("effect");
        }
        if (reviewed.outsideContent() && !draft.outsideContent()) {
            out.add("outside content");
        }
        if (reviewedTier != null && draft.riskTier() != null && draft.riskTier().ordinal() < reviewedTier.ordinal()) {
            out.add("risk");
        }
        ToolEffect checked = got == null ? null : got;
        if (checked == null) {
            return out; // an unreviewed tool is checked as both a change and a send: no field of it is looser
        }
        if (reviewed.targetArg() != null) {
            boolean other = draft.targetArg() != null && !reviewed.targetArg().equals(draft.targetArg());
            boolean none = draft.targetArg() == null;
            if (other || (none && checked != ToolEffect.WRITE)) {
                out.add("target");
            }
        } else if (checked == ToolEffect.WRITE && draft.targetArg() != null) {
            out.add("target"); // a change with no target is held on every call; one checked against an input is not
        }
        if (Objects.equals(reviewed.targetArg(), draft.targetArg()) && draft.targetIsList()
                && !reviewed.targetIsList()) {
            out.add("list");
        }
        if (checked == ToolEffect.WRITE) {
            if (reviewed.sideArg() != null && !reviewed.sideArg().equals(draft.actionArg())) {
                out.add("action");
            }
            if (reviewed.quantityArg() != null && !reviewed.quantityArg().equals(draft.quantityArg())) {
                out.add("amount");
            }
        }
        if (checked == ToolEffect.SEND && reviewed.recipientArg() != null && draft.recipientArg() != null
                && !reviewed.recipientArg().equals(draft.recipientArg())) {
            out.add("recipient");
        }
        return out;
    }
}
