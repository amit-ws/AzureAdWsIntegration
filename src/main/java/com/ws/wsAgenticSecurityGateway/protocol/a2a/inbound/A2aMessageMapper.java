package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound.ToolCallOrchestrator;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.capture.SegmentMarks;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.reply.A2aReply;
import org.a2aproject.sdk.A2A;
import org.a2aproject.sdk.spec.Artifact;
import org.a2aproject.sdk.spec.DataPart;
import org.a2aproject.sdk.spec.FilePart;
import org.a2aproject.sdk.spec.FileWithBytes;
import org.a2aproject.sdk.spec.FileWithUri;
import org.a2aproject.sdk.spec.Message;
import org.a2aproject.sdk.spec.MessageSendParams;
import org.a2aproject.sdk.spec.Part;
import org.a2aproject.sdk.spec.Task;
import org.a2aproject.sdk.spec.TaskState;
import org.a2aproject.sdk.spec.TaskStatus;
import org.a2aproject.sdk.spec.TextPart;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Maps between the A2A wire (SDK spec types) and the gateway's neutral model at the inbound boundary: an
 * inbound {@link MessageSendParams} becomes the target skill name + arguments for a {@code Hop(SKILL)}, and a
 * governed {@link CapabilityResult} maps back into an A2A {@link Task}.
 *
 * <p>The A2A message names its target gateway skill in {@code message.metadata.skillId} (fallback:
 * {@code params.metadata.skillId}); its text parts concatenate into the {@code input} argument, and structured
 * arguments ride on {@code message.metadata.arguments}. Keeping this mapping in one place mirrors the MCP
 * inbound facade — the spine and PDP only ever see the neutral {@code Hop}/{@code CapabilityResult}.
 */
final class A2aMessageMapper {

    /** Metadata key on the A2A message naming the gateway skill to invoke. */
    static final String SKILL_ID_KEY = "skillId";
    /** Metadata key carrying structured skill arguments (a map). */
    static final String ARGUMENTS_KEY = "arguments";
    /** Message-metadata key carrying the person's exact words (intent-authZ; only the console sends it). */
    static final String USER_UTTERANCE_KEY = "userUtterance";
    /** Message-metadata key carrying the console's turn id (intent-authZ). */
    static final String TURN_ID_KEY = "turnId";
    /** Message-metadata key carrying the console's earlier turn this turn finishes (build order step 71). */
    static final String FINISHES_TURN_KEY = "finishesTurn";
    /** Message-metadata keys carrying the console's conversation and its message's time (build order step 72). */
    static final String CONVERSATION_ID_KEY = "conversationId";
    static final String MESSAGE_AT_KEY = "messageAt";
    /** Message-metadata key carrying which of the person's words they typed and which they pasted (step 74). */
    static final String UTTERANCE_MARKS_KEY = SegmentMarks.METADATA_KEY;

    /** Turns a data part's value into the plain maps, lists and values the SDK writes. */
    private static final ObjectMapper DATA_JSON = new ObjectMapper();

    private A2aMessageMapper() {
    }

    /**
     * The person's words and turn id from the message metadata (next to {@code skillId}). Words found on the params
     * metadata or inside the {@code arguments} map are the wrong carrier, even when a copy is also in the right place:
     * that copy would flow into arguments, policy context and audit. Only the words key counts: a {@code turnId}
     * alone (for example an agent's own argument of that name) is not the person's words. The words are never added
     * to the skill arguments.
     */
    static TurnWords turnWords(MessageSendParams params) {
        Map<String, Object> messageMeta = params.message() != null ? params.message().metadata() : null;
        Object args = metaValue(messageMeta, ARGUMENTS_KEY);
        boolean elsewhere = metaValue(params.metadata(), USER_UTTERANCE_KEY) != null
                || (args instanceof Map<?, ?> m && m.get(USER_UTTERANCE_KEY) != null);
        if (elsewhere) {
            return TurnWords.wrongCarrier();
        }
        TurnWords words = TurnWords.fromValues(metaValue(messageMeta, USER_UTTERANCE_KEY),
                metaValue(messageMeta, TURN_ID_KEY));
        SegmentMarks.Cut cut = words.status() == TurnWords.Status.TOO_LONG ? cut(messageMeta) : null;
        return cut != null ? TurnWords.fromValues(cut.words(), metaValue(messageMeta, TURN_ID_KEY)) : words;
    }

    /**
     * Build order step 75: words over the size the gateway reads, cut to the parts the person typed as their marks say;
     * null when the words aren't over it, can't be cut, or aren't valid text.
     */
    private static SegmentMarks.Cut cut(Map<String, Object> messageMeta) {
        return SegmentMarks.cut(TurnWords.longValueWords(metaValue(messageMeta, USER_UTTERANCE_KEY)),
                metaValue(messageMeta, UTTERANCE_MARKS_KEY));
    }

    /**
     * The console's turn id from the message metadata, when it is well-formed (M0b): it names the call's run, also
     * when the words can't be used. Null otherwise.
     */
    static String turnId(MessageSendParams params) {
        Map<String, Object> messageMeta = params.message() != null ? params.message().metadata() : null;
        Object value = metaValue(messageMeta, TURN_ID_KEY);
        return value instanceof String s && TurnWords.validTurnId(s) ? s : null;
    }

    /**
     * Build order step 71: the console's earlier turn this turn finishes ("Finish the answer"), from the message
     * metadata, when it is well-formed. Null otherwise. Never added to the skill arguments.
     */
    static String finishesTurn(MessageSendParams params) {
        Map<String, Object> messageMeta = params.message() != null ? params.message().metadata() : null;
        Object value = metaValue(messageMeta, FINISHES_TURN_KEY);
        return value instanceof String s && TurnWords.validTurnId(s) ? s : null;
    }

    /**
     * Build order step 72: the console's conversation (chat) this turn belongs to, from the message metadata, when it is
     * well-formed. Null otherwise. Never added to the skill arguments.
     */
    static String conversationId(MessageSendParams params) {
        Map<String, Object> messageMeta = params.message() != null ? params.message().metadata() : null;
        Object value = metaValue(messageMeta, CONVERSATION_ID_KEY);
        return value instanceof String s && TurnWords.validConversationId(s) ? s : null;
    }

    /**
     * Build order step 72: when the console received the person's message (epoch milliseconds), from the message
     * metadata, when it is well-formed. Null otherwise. Never added to the skill arguments.
     */
    static Long messageAt(MessageSendParams params) {
        Map<String, Object> messageMeta = params.message() != null ? params.message().metadata() : null;
        return TurnWords.messageAt(metaValue(messageMeta, MESSAGE_AT_KEY));
    }

    /**
     * Build order step 74: which of the person's words they typed and which they pasted, from the message metadata, as
     * sent (read with the words by the front door, which counts anything unreadable as pasted). Null when absent.
     * Never added to the skill arguments.
     */
    static Object utteranceMarks(MessageSendParams params) {
        Map<String, Object> messageMeta = params.message() != null ? params.message().metadata() : null;
        // Build order step 75: words over the size the gateway reads go on cut to their typed parts, with the marks of
        // the cut words (the same cut as the words', worked out from the same message).
        SegmentMarks.Cut cut = TurnWords.longValueWords(metaValue(messageMeta, USER_UTTERANCE_KEY)) != null
                ? cut(messageMeta) : null;
        return cut != null ? cut.marks() : metaValue(messageMeta, UTTERANCE_MARKS_KEY);
    }

    /** The target skill name from the message metadata (then the params metadata), or {@code null} if unnamed. */
    static String resolveSkillName(MessageSendParams params) {
        Object skill = metaValue(params.message() != null ? params.message().metadata() : null, SKILL_ID_KEY);
        if (skill == null) {
            skill = metaValue(params.metadata(), SKILL_ID_KEY);
        }
        return skill != null ? String.valueOf(skill) : null;
    }

    /** Skill arguments: the concatenated text parts as {@code input}, plus any {@code arguments} metadata map. */
    static Map<String, Object> toArguments(MessageSendParams params) {
        Map<String, Object> args = new HashMap<>();
        Message message = params.message();
        if (message != null && message.parts() != null) {
            StringBuilder text = new StringBuilder();
            for (Part<?> part : message.parts()) {
                if (part instanceof TextPart tp && tp.text() != null && !tp.text().isBlank()) {
                    if (text.length() > 0) {
                        text.append('\n');
                    }
                    text.append(tp.text());
                }
            }
            if (text.length() > 0) {
                args.put("input", text.toString());
            }
        }
        Object structured = metaValue(message != null ? message.metadata() : null, ARGUMENTS_KEY);
        if (structured instanceof Map<?, ?> map) {
            map.forEach((k, v) -> args.put(String.valueOf(k), v));
        }
        return args;
    }

    /**
     * The governed result as an A2A {@link Task} (M2 Stage 8, design 5.10). A gateway error is FAILED with its words, as
     * before. Another agent's reply is read again from the payload: its real final state (failed, rejected and canceled
     * kept; anything unfinished FAILED, with a plain sentence first), every part of its message in its sequence, its
     * artifacts, the file rule applied, and never its metadata. A reply of one text part is exactly the message it was
     * before Stage 8, so the agents that read the first text are unaffected.
     */
    static Task toTask(MessageSendParams params, CapabilityResult result) {
        // contextId is required on a Task; if the inbound message carried none, mint a conversation context.
        String contextId = params.message() != null && params.message().contextId() != null
                ? params.message().contextId()
                : UUID.randomUUID().toString();
        String taskId = UUID.randomUUID().toString();
        if (result.waitingOn() != null) {
            // Build order step 87: work handed to another agent waits for the person. The task is the hold it waits
            // on, so the asking agent can read it later on its own credential.
            return Task.builder().id(result.waitingOn().toString()).contextId(contextId)
                    .status(new TaskStatus(TaskState.TASK_STATE_AUTH_REQUIRED,
                            A2A.toAgentMessage(result.waitingMessage() != null ? result.waitingMessage() : ""),
                            OffsetDateTime.now()))
                    .build();
        }
        if (result.error() || (result.payload() != null && !(result.payload() instanceof JsonNode))) {
            TaskState state = result.error() ? TaskState.TASK_STATE_FAILED : TaskState.TASK_STATE_COMPLETED;
            Message reply = A2A.toAgentMessage(result.summary() != null ? result.summary() : "");
            Task.Builder failed = Task.builder().id(taskId).contextId(contextId)
                    .status(new TaskStatus(state, reply, OffsetDateTime.now()));
            if (result.recordNotSaved()) {
                // The gateway's own refusal, marked so the caller can say it wasn't a block (build order step 56).
                failed.metadata(Map.of(ToolCallOrchestrator.NOT_RUN_KEY, ToolCallOrchestrator.NOT_RECORDED));
            }
            return failed.build();
        }
        A2aReply reply = A2aReply.parse((JsonNode) result.payload());
        Task.Builder task = Task.builder().id(taskId).contextId(contextId)
                .status(new TaskStatus(taskState(reply.state()), message(reply.replyParts()), OffsetDateTime.now()));
        List<Artifact> artifacts = reply.artifacts().stream()
                .map(a -> Artifact.builder().artifactId(a.id()).name(a.name()).description(a.description())
                        .parts(sdkParts(a.parts())).build())
                .toList();
        if (!artifacts.isEmpty()) {
            task.artifacts(artifacts);
        }
        return task.build();
    }

    /** What the asking agent reads about its handover while the person hasn't answered (build order step 87). */
    static final String HANDOVER_WAITING = "Waiting for the person's approval (ref %s). It runs once if they approve, "
            + "and the result goes to them. Do not send it again.";
    static final String HANDOVER_RUNNING = "The person approved it, and it is running now.";
    static final String HANDOVER_DONE = "The person approved it, and it ran once. The result went to them.";
    static final String HANDOVER_FAILED = "The person approved it, but it didn't finish.";
    static final String HANDOVER_DECLINED = "The person declined it, so it was not run.";
    static final String HANDOVER_EXPIRED = "Nobody approved it in time, so it was not run.";
    static final String HANDOVER_ENDED = "The person's request ended before it was approved, so it was not run.";

    /**
     * Build order step 87: a waiting handover as its asking agent's task: waiting for the person (auth-required),
     * running, completed, failed, rejected when the person declined, canceled when nobody approved it in time or the
     * request ended. Its status only: the result goes to the person.
     */
    static Task handoverTask(StoredHold h, Instant now) {
        TaskState state;
        String said;
        switch (h.status()) {
            case PENDING -> {
                boolean live = h.pendingAt(now);
                state = live ? TaskState.TASK_STATE_AUTH_REQUIRED : TaskState.TASK_STATE_CANCELED;
                said = live ? String.format(HANDOVER_WAITING, h.id()) : HANDOVER_EXPIRED;
            }
            case APPROVED, EXECUTING -> {
                state = TaskState.TASK_STATE_WORKING;
                said = HANDOVER_RUNNING;
            }
            case DONE -> {
                state = TaskState.TASK_STATE_COMPLETED;
                said = HANDOVER_DONE;
            }
            case REJECTED -> {
                state = TaskState.TASK_STATE_REJECTED;
                said = HANDOVER_DECLINED;
            }
            case EXPIRED -> {
                state = TaskState.TASK_STATE_CANCELED;
                said = HANDOVER_EXPIRED;
            }
            case CANCELLED -> {
                state = TaskState.TASK_STATE_CANCELED;
                said = HANDOVER_ENDED;
            }
            default -> {
                state = TaskState.TASK_STATE_FAILED;
                said = HANDOVER_FAILED;
            }
        }
        HoldEnvelope.Actor actor = h.envelope() != null ? h.envelope().actor() : null;
        String contextId = actor != null && actor.sessionId() != null && !actor.sessionId().isBlank()
                ? actor.sessionId() : h.id().toString();
        return Task.builder().id(h.id().toString()).contextId(contextId)
                .status(new TaskStatus(state, A2A.toAgentMessage(said), OffsetDateTime.now())).build();
    }

    /** Completed, failed, rejected and canceled as they are; every unfinished or unreadable state as failed. */
    static TaskState taskState(A2aReply.State state) {
        return switch (state) {
            case COMPLETED -> TaskState.TASK_STATE_COMPLETED;
            case REJECTED -> TaskState.TASK_STATE_REJECTED;
            case CANCELED -> TaskState.TASK_STATE_CANCELED;
            default -> TaskState.TASK_STATE_FAILED;
        };
    }

    /** One text part (or none) is the message as before Stage 8; more parts keep their sequence. */
    private static Message message(List<A2aReply.Part> parts) {
        if (parts.isEmpty()) {
            return A2A.toAgentMessage("");
        }
        if (parts.size() == 1 && parts.get(0).plainText()) {
            return A2A.toAgentMessage(parts.get(0).text());
        }
        return Message.builder().role(Message.Role.ROLE_AGENT).parts(sdkParts(parts))
                .messageId(UUID.randomUUID().toString()).build();
    }

    private static String orEmpty(String s) {
        return s != null ? s : "";
    }

    private static List<Part<?>> sdkParts(List<A2aReply.Part> parts) {
        List<Part<?>> out = new ArrayList<>(parts.size());
        for (A2aReply.Part p : parts) {
            out.add(switch (p.kind()) {
                case TEXT, WITHHELD -> new TextPart(p.text());
                case DATA -> new DataPart(DATA_JSON.convertValue(p.data(), Object.class));
                // The SDK writes a file's name and media type only when not empty, and can't write a null one.
                case FILE_URI -> new FilePart(new FileWithUri(orEmpty(p.mediaType()), orEmpty(p.name()), p.uri()));
                case FILE_TEXT -> new FilePart(new FileWithBytes(p.mediaType() != null ? p.mediaType() : "text/plain",
                        orEmpty(p.name()), p.base64()));
            });
        }
        return out;
    }

    private static Object metaValue(Map<String, Object> metadata, String key) {
        return metadata != null ? metadata.get(key) : null;
    }
}
