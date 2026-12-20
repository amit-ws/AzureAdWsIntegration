package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound.ToolCallOrchestrator;
import org.a2aproject.sdk.spec.Message;
import org.a2aproject.sdk.spec.MessageSendParams;
import org.a2aproject.sdk.spec.Task;
import org.a2aproject.sdk.spec.TaskState;
import org.a2aproject.sdk.spec.TextPart;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 56: a skill step the gateway refused because its decision couldn't be recorded is a FAILED task with
 * the gateway's words and the gateway's own mark, so the calling agent can tell it apart from a block. Only the gateway
 * sets the mark; every other failed task carries none.
 */
class A2aMessageMapperNotRunTest {

    private static MessageSendParams params() {
        Message message = Message.builder().role(Message.Role.ROLE_USER).messageId("m-1").contextId("ctx-1")
                .parts(List.of(new TextPart("ask"))).build();
        return new MessageSendParams(message, null, null);
    }

    @Test
    @DisplayName("not recorded: FAILED, the gateway's words, and the not-run mark")
    void notRecordedIsMarked() {
        String words = "[-33025] The gateway couldn't save its record of this step, so it didn't run it: skill "
                + "'news.sentiment' on server 'news'. Nothing was sent; send it again in a moment.";
        Task task = A2aMessageMapper.toTask(params(), CapabilityResult.notRecorded(words));
        assertThat(task.status().state()).isEqualTo(TaskState.TASK_STATE_FAILED);
        assertThat(task.contextId()).isEqualTo("ctx-1");
        assertThat(task.status().message().parts()).singleElement()
                .satisfies(p -> assertThat(((TextPart) p).text()).isEqualTo(words));
        assertThat(task.metadata()).isEqualTo(Map.of(ToolCallOrchestrator.NOT_RUN_KEY,
                ToolCallOrchestrator.NOT_RECORDED));
    }

    @Test
    @DisplayName("any other refusal: FAILED with its words and no mark")
    void otherRefusalsUnmarked() {
        Task task = A2aMessageMapper.toTask(params(), CapabilityResult.error("[-33001] Policy violation: no"));
        assertThat(task.status().state()).isEqualTo(TaskState.TASK_STATE_FAILED);
        assertThat(task.metadata()).isNullOrEmpty();
    }
}
