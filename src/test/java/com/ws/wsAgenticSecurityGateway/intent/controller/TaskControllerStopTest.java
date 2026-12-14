package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalGuard;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalService;
import com.ws.wsAgenticSecurityGateway.intent.service.MyRequestsService;
import com.ws.wsAgenticSecurityGateway.intent.service.PersonTrailService;
import com.ws.wsAgenticSecurityGateway.intent.service.RequestStopService;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The request Stop's HTTP route (M1 step 5): the guard's answer, the refusal record, the service's reply as is. */
class TaskControllerStopTest {

    private static final ApprovalGuard.Person PERSON =
            new ApprovalGuard.Person("sub-1", "http://localhost:8180/realms/ws-gateway", "amitdev.local", "amit", null);

    private final ApprovalGuard guard = mock(ApprovalGuard.class);
    private final RequestStopService stops = mock(RequestStopService.class);
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.standaloneSetup(new TaskController(guard, mock(TaskViewService.class),
                mock(PersonTrailService.class), stops, mock(MyRequestsService.class))).build();
    }

    private static Map<String, Object> body(String key, Object value) {
        Map<String, Object> b = new LinkedHashMap<>();
        b.put(key, value);
        return b;
    }

    @Test
    @DisplayName("the person check is the session's, like reading the request (a Stop only takes authority away, so "
            + "no recent sign-in): the service's 200 goes out as is")
    void stopsWithTheSessionCheck() throws Exception {
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(PERSON, null));
        Map<String, Object> b = body("outcome", "stopped");
        b.put("message", "Stopped. Nothing more will run for this request.");
        when(stops.stopOwnTurn(eq(PERSON), eq("turn-1"), any())).thenReturn(new ApprovalService.Reply(200, b, null));

        mvc.perform(post("/api/tasks/turn/turn-1/stop")).andExpect(status().isOk())
                .andExpect(jsonPath("$.outcome").value("stopped"))
                .andExpect(jsonPath("$.message").value("Stopped. Nothing more will run for this request."))
                .andExpect(header().doesNotExist("Retry-After"));
        verify(guard, never()).check(any(), eq(true), any());
    }

    @Test
    @DisplayName("a 503 that asks to try again carries Retry-After")
    void notSavedCarriesRetryAfter() throws Exception {
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(PERSON, null));
        Map<String, Object> b = body("error", "Stopped for now, but it couldn't be saved. Press Stop again.");
        b.put("tryAgain", true);
        when(stops.stopOwnTurn(eq(PERSON), eq("turn-1"), any())).thenReturn(new ApprovalService.Reply(503, b, 5));

        mvc.perform(post("/api/tasks/turn/turn-1/stop")).andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("Stopped for now, but it couldn't be saved. Press Stop again."))
                .andExpect(jsonPath("$.tryAgain").value(true))
                .andExpect(header().string("Retry-After", "5"));
    }

    @Test
    @DisplayName("a refused sign-in: the guard's refusal and challenge, the refusal recorded, nothing stopped")
    void refusedSignIn() throws Exception {
        ApprovalGuard.Refusal refusal = new ApprovalGuard.Refusal(401, "BAD_TOKEN", "Please sign in again.",
                "Bearer error=\"invalid_token\"", null);
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(null, refusal));

        mvc.perform(post("/api/tasks/turn/turn-1/stop")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Please sign in again."))
                .andExpect(jsonPath("$.signInAgain").value(true))
                .andExpect(header().exists("WWW-Authenticate"));
        verify(stops).recordRefusedSignIn(refusal, "turn-1");
        verify(stops, never()).stopOwnTurn(any(), any(), any());
    }

    @Test
    @DisplayName("only POST stops: a GET on the Stop path stops nothing")
    void onlyPostStops() throws Exception {
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(PERSON, null));
        mvc.perform(get("/api/tasks/turn/turn-1/stop")).andExpect(status().is4xxClientError());
        verify(stops, never()).stopOwnTurn(any(), any(), any());
    }
}
