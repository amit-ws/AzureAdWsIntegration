package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.wording.Reason;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.model.RuleKind;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.sts.model.TaskRefClaim;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Files a call a door refused for who was asking as a step of the person's own request that wasn't run (engine plan
 * section 19, Step 48), so their screens say what happened and why: a handover or a tool call an agent made for them
 * after an administrator blocked them, revoked the request's access, or blocked the agent's service identity. The
 * dashboard's run report lists such refusals from the records; this is the person's own view of them.
 *
 * <p>The request is named only by a pass the gateway issued (its task reference, exactly {@code {id, s256}}), for the
 * tenant the door decided for the call; a reference on any other token is ignored, as the task binder ignores it. It
 * is then checked as every step's request is (TaskStore.check): the same fingerprint, the verified person at the root
 * of the pass's chain as its owner, the same tenant. Only a refusal inside the person's own request is filed, as for
 * any step (VALID, STOPPED, REVOKED, SUPERSEDED or EXPIRED). The request's state is never created here, so nothing is filed for a
 * request the gateway doesn't hold (task checks off), and a request in Watch only has no view to show it. Only the
 * step's kind, the plain names of the agent or server and of the skill or tool, and the reason in the step list's own
 * words are kept. Never throws.
 */
@Slf4j
@Component
public class DoorRefusalSteps {

    /** The request checks whose steps the person may see: about the person's own request (as IntentFactsService). */
    private static final Set<TaskCheck.Result> FILED = Set.of(TaskCheck.Result.VALID, TaskCheck.Result.STOPPED,
            TaskCheck.Result.REVOKED, TaskCheck.Result.SUPERSEDED, TaskCheck.Result.EXPIRED);

    /**
     * The calls by which an agent acts for a request at either door: one refused for who was asking is a step of the
     * request that wasn't run (the tool door's calls, prompts and reads, and the agent door's handovers). A list only
     * looks, so it isn't one. The request lists count them from the records with the same methods and codes
     * (GatewayAuditLogRepository.countRunSteps).
     */
    public static final Set<String> STEP_METHODS = Set.of("tools/call", "prompts/get", "resources/read",
            "resources/templates/read", "message/send");

    /**
     * The opening of a tool session for a request. For an agent that opens a session per call it is the start of that
     * call, so the door refusing it for the person, the service identity or the pass is a step that wasn't run
     * ({@link #OPENING_REFUSALS}). An opening by an agent that is itself blocked or removed isn't refused: it goes
     * through, flagged, and the call on it is what's refused and counted, so the opening's record isn't a step too.
     */
    public static final String OPENING = "initialize";

    /** The refusals of a tool session's opening that are a step of the request (see {@link #OPENING}). */
    public static final Set<GatewayErrorCode> OPENING_REFUSALS = Set.of(GatewayErrorCode.HUMAN_BLOCKED,
            GatewayErrorCode.HUMAN_PENDING_APPROVAL, GatewayErrorCode.NHI_BLOCKED,
            GatewayErrorCode.NHI_PENDING_APPROVAL, GatewayErrorCode.TOKEN_REVOKED);

    /** The records a door writes when it refuses a call for who was asking. */
    private static final Set<AuditEventType> REFUSAL_RECORDS = Set.of(AuditEventType.HUMAN_CONNECTION_REJECTED,
            AuditEventType.NHI_CONNECTION_REJECTED, AuditEventType.AGENT_CONNECTION_REJECTED);

    private final TaskStateRegistry states;
    private final TaskStore tasks;
    private final StsJwtDecoder sts;
    private final CapabilityRegistryService capabilities;

    public DoorRefusalSteps(TaskStateRegistry states, TaskStore tasks, StsJwtDecoder sts,
                            CapabilityRegistryService capabilities) {
        this.states = states;
        this.tasks = tasks;
        this.sts = sts;
        this.capabilities = capabilities;
    }

    /**
     * Whether a door's record is a refused step of a request (Step 48): a call by which an agent acts for it, refused
     * for who was asking (the person, the request's access, the calling agent or its service identity), or a tool
     * session's opening refused for the person, the service identity or the pass. A list, a session's own refusals and
     * the tenant rule aren't steps.
     */
    public static boolean isRefusedStep(AuditEventType type, String method, Integer code) {
        if (type == null || !REFUSAL_RECORDS.contains(type) || code == null || !isStep(method, code)) {
            return false;
        }
        return StepWords.refusedAtDoor(GatewayErrorCode.byCode(code)) != null;
    }

    /**
     * Whether a door's refusal of this method, with this code, was a step of the request rather than an agent's
     * connection: a call (STEP_METHODS), or a tool session's opening the door refused for the person, the service
     * identity or the pass (OPENING_REFUSALS).
     */
    public static boolean isStep(String method, Integer code) {
        if (method == null) {
            return false;
        }
        if (STEP_METHODS.contains(method)) {
            return true;
        }
        return OPENING.equals(method) && code != null && OPENING_REFUSALS.contains(GatewayErrorCode.byCode(code));
    }

    /**
     * Files the refused call on the person's request its pass names, when it names one.
     *
     * @param claims     the verified token's claims
     * @param issuer     the verified token's issuer
     * @param tenant     the tenant the door decided for the call
     * @param type       what was called: a skill at the agent door; a tool, prompt or resource at the tool door
     * @param publicName the skill's or tool's public name, or null when the call named none
     * @param code       why the door refused it
     */
    public void refused(Map<?, ?> claims, String issuer, String tenant, CapabilityType type, String publicName,
                        GatewayErrorCode code) {
        try {
            Reason reason = StepWords.refusedAtDoor(code);
            if (reason == null || claims == null || issuer == null || sts == null || !sts.handles(issuer)) {
                return;
            }
            if (tenant == null || !tenant.equals(claims.get("ws_tenant"))) {
                return;
            }
            Optional<TaskRefClaim.Value> ref = TaskRefClaim.fromClaim(claims.get(TaskRefClaim.NAME));
            if (ref.isEmpty()) {
                return;
            }
            Optional<TaskState> state = states.find(ref.get().id());
            if (state.isEmpty()) {
                return;
            }
            // The person's own request only: the verified person at the root of the pass's chain owns it.
            Principal root = ActChain.fromClaim(claims.get("act_chain")).root();
            if (root == null || root.type() != Principal.PrincipalType.HUMAN || !root.verified()) {
                return;
            }
            TaskCheck check = tasks.check(ref.get().id(), ref.get().s256(), root.id(), root.idp(), tenant,
                    Instant.now(), false);
            if (check == null || check.result() == null || !FILED.contains(check.result())) {
                return;
            }
            // Named as any step is (StepWords.step): the agent or server and the skill or tool the registry gives the
            // public name; a read only by its kind.
            String service = null;
            String action = type == CapabilityType.RESOURCE ? null : publicName;
            if (publicName != null && type != null && capabilities != null) {
                Optional<CapabilityDescriptor> d = capabilities.lookupByPublicName(publicName)
                        .filter(x -> x.getType() != null && x.getType().name().equals(type.name()));
                if (d.isPresent()) {
                    service = d.get().getServerConfigName();
                    if (action != null && d.get().getOriginalName() != null) {
                        action = d.get().getOriginalName();
                    }
                }
            }
            state.get().recordStep(TaskStep.of(Instant.now(), StepWords.kindOf(type), StepWords.plainName(service),
                    StepWords.plainName(action), false, TaskStep.Status.NOT_RUN, reason.text(), reason.code().name(),
                    RuleKind.DOOR, null));
            log.info("Door: a refused call was filed on request {} as not run ({})", ref.get().id(), code.name());
        } catch (RuntimeException e) {
            log.warn("Door: couldn't file a refused call on the person's request ({})", e.getClass().getSimpleName());
        }
    }
}
