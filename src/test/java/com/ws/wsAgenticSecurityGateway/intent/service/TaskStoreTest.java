package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.ExcludedValue;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.NewTask;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.model.TypedWords;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The task store (intent-authZ MVP, piece 3): one task per console turn, kept as exact bytes with a fingerprint, the
 * person's words encrypted, and a check that every later step can trust.
 *
 * <p>The repository is a mock over an in-memory map (the house pattern); the real table is exercised by the full
 * application test against the local database.
 */
class TaskStoreTest {

    private static final Instant NOW = Instant.parse("2026-11-28T10:00:00Z");
    private static final String WORDS = "share me aaa stock news, and its pricing";

    private final Map<UUID, IntentTaskEntity> rows = new LinkedHashMap<>();
    private final AtomicInteger saves = new AtomicInteger();
    private IntentTaskRepository repository;
    private static final String OLD_SETTING = "task-store-test-old-setting";
    private com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService crypto;
    private TaskStateRegistry states;
    private TaskStore store;

    @BeforeEach
    void setUp() {
        rows.clear();
        saves.set(0);
        repository = mock(IntentTaskRepository.class);
        when(repository.save(any())).thenAnswer(inv -> {
            IntentTaskEntity e = inv.getArgument(0);
            saves.incrementAndGet();
            rows.put(e.getId(), e);
            return e;
        });
        when(repository.findById(any())).thenAnswer(inv -> Optional.ofNullable(rows.get((UUID) inv.getArgument(0))));
        when(repository.findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(anyString(), anyString(), anyString(),
                anyString())).thenAnswer(inv -> rows.values().stream()
                .filter(r -> r.getWsTenantName().equals(inv.getArgument(0))
                        && r.getOwnerSub().equals(inv.getArgument(1))
                        && r.getFrontDoorAzp().equals(inv.getArgument(2))
                        && r.getTurnId().equals(inv.getArgument(3)))
                .findFirst());
        when(repository.findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnIdIn(anyString(), anyString(), anyString(),
                any())).thenAnswer(inv -> rows.values().stream()
                .filter(r -> r.getWsTenantName().equals(inv.getArgument(0))
                        && r.getOwnerSub().equals(inv.getArgument(1))
                        && r.getFrontDoorAzp().equals(inv.getArgument(2))
                        && ((java.util.Collection<?>) inv.getArgument(3)).contains(r.getTurnId()))
                .toList());
        when(repository.findStopFacts(any())).thenAnswer(inv -> java.util.Optional.ofNullable(rows.get((UUID) inv.getArgument(0)))
                .map(e -> (com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository.StopFacts)
                        new com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository.StopFacts() {
                            public String getWsTenantName() { return e.getWsTenantName(); }
                            public String getTaskS256() { return e.getTaskS256(); }
                            public String getStatus() { return e.getStatus(); }
                        }));
        when(repository.markStopped(any(), any(), any(), any(), any())).thenAnswer(inv -> {
            IntentTaskEntity e = rows.get((UUID) inv.getArgument(0));
            if (e == null || !"ACTIVE".equals(e.getStatus())) {
                return 0;
            }
            e.setStatus("STOPPED");
            e.setStatusReason(inv.getArgument(1));
            e.setStatusChangedAt(inv.getArgument(2));
            e.setStatusSeal(inv.getArgument(3));
            e.setStatusKeyId(inv.getArgument(4));
            return 1;
        });

        when(repository.markSuperseded(any(), any(), any(), any(), any())).thenAnswer(inv -> {
            IntentTaskEntity e = rows.get((UUID) inv.getArgument(0));
            if (e == null || !"ACTIVE".equals(e.getStatus())) {
                return 0;
            }
            e.setStatus("SUPERSEDED");
            e.setStatusReason(inv.getArgument(1));
            e.setStatusChangedAt(inv.getArgument(2));
            e.setStatusSeal(inv.getArgument(3));
            e.setStatusKeyId(inv.getArgument(4));
            return 1;
        });
        when(repository.findInConversation(any(), any(), any(), any(), any(), any(), any())).thenAnswer(inv ->
                rows.values().stream()
                        .filter(r -> r.getWsTenantName().equals(inv.getArgument(0))
                                && r.getOwnerSub().equals(inv.getArgument(1))
                                && r.getFrontDoorAzp().equals(inv.getArgument(2))
                                && inv.getArgument(3).equals(r.getConversationId())
                                && !r.getCreatedAt().isBefore(inv.getArgument(4))
                                && !r.getId().equals(inv.getArgument(5)))
                        .sorted(java.util.Comparator.comparing(IntentTaskEntity::getCreatedAt).reversed())
                        .toList());

        IntentProperties props = new IntentProperties();
        states = new TaskStateRegistry(props);
        crypto = TestCrypto.crypto(OLD_SETTING);
        store = new TaskStore(repository, crypto, props, states);
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────────────────────

    /** Seals a row's status as the gateway does when it changes it (build order step 57). */
    private void sealAsTheGateway(IntentTaskEntity row) {
        row.setStatusSeal(TaskStatusSeal.seal(crypto, row.getStatusKeyId(), row.getId(), row.getTaskS256(),
                row.getStatus(), row.getStatusReason(), row.getStatusChangedAt()));
    }

    private static CaptureInfo model() {
        return new CaptureInfo(CaptureMethod.MODEL, null, "test-model", "file-hash", "p1", "v1");
    }

    private static TaskSpec readSpec() {
        int at = WORDS.indexOf("aaa");
        return TaskFixtures.spec(TaskMode.READ, false,
                List.of(new TaskTarget("AAA", at, at + 3, TaskTarget.Provenance.MAPPED)),
                null, null, false, null, model());
    }

    private static TaskSpec writeSpec() {
        String w = "buy 10 aaa";
        return TaskFixtures.spec(TaskMode.WRITE, false,
                List.of(new TaskTarget("AAA", 7, 10, TaskTarget.Provenance.MAPPED)),
                new TaskSlot("BUY", 0, 3), new TaskSlot("10", 4, 6), false, null, model());
    }

    private static NewTask newTask(String turn, String words, TaskSpec spec) {
        return new NewTask("tenant-a", "sub-1", "https://idp.example/realms/r", "agent-console",
                "person@example.com", "person", turn, words, spec, "trace-1");
    }

    private static NewTask newTask(String turn) {
        return newTask(turn, WORDS, readSpec());
    }

    private TaskCheck check(TaskRef ref) {
        return store.check(ref.id(), ref.s256(), "sub-1", "https://idp.example/realms/r", "tenant-a", NOW, false);
    }

    // ── create ───────────────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("keys (step 55)")
    class Keys {

        @Test
        @DisplayName("a rotation: a task keeps its key and its words still read; a new task names the new key")
        void rotation() {
            TaskRef before = store.create(newTask("turn-k1"), NOW);
            String key = rows.get(before.id()).getKeyId();
            String rotated = crypto.keys().rotate("tenant-a", "admin", "test").newKeyId();

            assertThat(store.keyIdOf(before.id())).isEqualTo(key).isNotEqualTo(rotated);
            assertThat(store.findWords(before.id())).contains(WORDS);
            TaskRef after = store.create(newTask("turn-k2"), NOW);
            assertThat(store.keyIdOf(after.id())).isEqualTo(rotated);
            assertThat(rows.get(after.id()).getWordsEnc()).startsWith("ENCv2:" + rotated + ":");
        }

        @Test
        @DisplayName("a task from before keys had ids names no key; its words read with the old key setting only")
        void beforeKeyIds() {
            TaskRef ref = store.create(newTask("turn-k3"), NOW);
            IntentTaskEntity row = rows.get(ref.id());
            row.setKeyId(null);
            row.setWordsEnc(TestCrypto.encryptedBeforeKeyIds(OLD_SETTING, TaskStore.WORDS_WRAPPER + WORDS));
            TaskStore fresh = new TaskStore(repository, crypto, new IntentProperties(), states);
            assertThat(fresh.keyIdOf(ref.id())).isNull();
            assertThat(fresh.findWords(ref.id())).contains(WORDS);

            TaskStore withoutOld = new TaskStore(repository, TestCrypto.crypto(), new IntentProperties(), states);
            assertThat(withoutOld.findWords(ref.id())).as("without the old key setting it can't be read").isEmpty();
        }

        @Test
        @DisplayName("words sealed with another key than the task names aren't read (another task's, say)")
        void wordsUnderAnotherKey() {
            TaskRef ref = store.create(newTask("turn-k5"), NOW);
            String rotated = crypto.keys().rotate("tenant-a", "admin", "test").newKeyId();
            TaskRef other = store.create(newTask("turn-k6", WORDS + " Also the news.", readSpec()), NOW);
            rows.get(ref.id()).setWordsEnc(rows.get(other.id()).getWordsEnc());
            assertThat(rows.get(other.id()).getKeyId()).isEqualTo(rotated);
            assertThat(store.findWords(ref.id())).isEmpty();
        }

        @Test
        @DisplayName("a task that isn't stored has no key, and isn't remembered as having none")
        void unknownTask() {
            UUID id = UUID.randomUUID();
            assertThat(store.keyIdOf(id)).isNull();
            assertThat(store.keyIdOf(null)).isNull();
            TaskRef ref = store.create(newTask("turn-k4"), NOW);
            IntentTaskEntity row = rows.remove(ref.id());
            row.setId(id);
            rows.put(id, row);
            assertThat(store.keyIdOf(id)).isEqualTo(row.getKeyId()).isNotNull();
        }
    }

    @Nested
    @DisplayName("create")
    class Create {

        @Test
        @DisplayName("stores the exact task bytes with their fingerprint; the words are encrypted, only their hash is in the bytes")
        void storesBytesAndFingerprint() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            IntentTaskEntity row = rows.get(ref.id());

            assertThat(row.getTaskS256()).hasSize(43)
                    .isEqualTo(CanonicalJson.s256(row.getTaskJson().getBytes(StandardCharsets.UTF_8)))
                    .isEqualTo(ref.s256());
            assertThat(row.getTaskJson()).doesNotContain(WORDS).contains(CanonicalJson.s256(WORDS));
            assertThat(row.getWordsS256()).isEqualTo(CanonicalJson.s256(WORDS));
            assertThat(row.getKeyId()).as("sealed with the tenant's active key, which it names").isNotBlank();
            assertThat(row.getWordsEnc()).startsWith("ENCv2:" + row.getKeyId() + ":").doesNotContain("pricing");
            assertThat(store.findWords(ref.id())).contains(WORDS);
            assertThat(store.keyIdOf(ref.id())).isEqualTo(row.getKeyId());
            assertThat(row.getStatus()).isEqualTo("ACTIVE");
            assertThat(row.getCreatedAt()).isEqualTo(LocalDateTime.ofInstant(NOW, ZoneOffset.UTC));
        }

        @Test
        @DisplayName("words that happen to look already encrypted are still encrypted, and read back exactly")
        void wordsLookingEncryptedAreStillEncrypted() {
            TaskSpec fallback = TaskFixtures.spec(TaskMode.READ, true, List.of(), null, null, false, null,
                    new CaptureInfo(CaptureMethod.FALLBACK, "model-down", null, null, null, "v1"));
            int n = 0;
            for (String words : List.of("ENCv1: what is going on today?", "ENCv2:dk-20261220-AAAAAAAA: going on?")) {
                TaskRef ref = store.create(newTask("turn-enc-" + n++, words, fallback), NOW);
                IntentTaskEntity row = rows.get(ref.id());
                assertThat(row.getWordsEnc()).startsWith("ENCv2:" + row.getKeyId() + ":").isNotEqualTo(words)
                        .doesNotContain("going on");
                assertThat(store.findWords(ref.id())).contains(words);
            }
        }

        @Test
        @DisplayName("stored words that can't be decrypted read back as nothing, not as an error")
        void unreadableWordsReadAsNothing() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            rows.get(ref.id()).setWordsEnc("ENCv1:not-really-encrypted");
            assertThat(store.findWords(ref.id())).isEmpty();
            rows.get(ref.id()).setWordsEnc("plain text that was never wrapped");
            assertThat(store.findWords(ref.id())).isEmpty();
            assertThat(store.findWords(UUID.randomUUID())).isEmpty();
        }

        @Test
        @DisplayName("the bytes are canonical: sorted keys, no spaces, and every field present")
        void canonicalBytes() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            String json = rows.get(ref.id()).getTaskJson();
            assertThat(json).startsWith("{\"exp\":").doesNotContain(": ").doesNotContain(", ");
            assertThat(json).contains("\"direction\":null", "\"amount\":null", "\"recipients\":[]",
                    "\"excluded\":[]", "\"ceilings\":[]", "\"offer\":[]", TaskStore.FORMAT_MARK,
                    "\"seal\":{\"conversation\":null,\"door\":null,\"form\":null,\"key\":\""
                            + rows.get(ref.id()).getKeyId() + "\",\"source\":\"PERSON\"}");
        }

        @Test
        @DisplayName("the envelope inside the bytes carries id, tenant, owner, turn and the typed task")
        void envelopeContent() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            TaskCheck c = check(ref);
            TaskEnvelope env = c.task().envelope();
            assertThat(env.v()).isEqualTo(3);
            assertThat(env.id()).isEqualTo(ref.id().toString());
            assertThat(env.seal()).isEqualTo(new TaskEnvelope.Seal(TaskEnvelope.Source.PERSON, null, null, null, null,
                    rows.get(ref.id()).getKeyId()));
            assertThat(env.tenant()).isEqualTo("tenant-a");
            assertThat(env.owner().sub()).isEqualTo("sub-1");
            assertThat(env.owner().azp()).isEqualTo("agent-console");
            assertThat(env.owner().email()).isEqualTo("person@example.com");
            assertThat(env.turnId()).isEqualTo("turn-1");
            assertThat(env.task().targets()).extracting(TaskTarget::value).containsExactly("AAA");
            assertThat(env.iat()).isEqualTo(NOW.getEpochSecond());
        }

        @Test
        @DisplayName("expiry: 15 minutes for a read task, 5 for a write task, 5 for a task that asks for a send")
        void expiry() {
            TaskRef read = store.create(newTask("t-read"), NOW);
            TaskRef write = store.create(newTask("t-write", "buy 10 aaa", writeSpec()), NOW);
            String sendWords = "email me the aaa news";
            TaskSpec send = TaskFixtures.spec(TaskMode.READ, false,
                    List.of(new TaskTarget("AAA", 13, 16, TaskTarget.Provenance.MAPPED)),
                    null, null, true, new TaskSlot("me", 6, 8), model());
            TaskRef sendTask = store.create(newTask("t-send", sendWords, send), NOW);

            assertThat(lifetime(read)).isEqualTo(900);
            assertThat(lifetime(write)).isEqualTo(300);
            assertThat(lifetime(sendTask)).isEqualTo(300);
            assertThat(rows.get(read.id()).getExpiresAt())
                    .isEqualTo(LocalDateTime.ofInstant(NOW.plusSeconds(900), ZoneOffset.UTC));
        }

        private long lifetime(TaskRef ref) {
            TaskEnvelope env = check(ref).task().envelope();
            return env.exp() - env.iat();
        }

        @Test
        @DisplayName("expiry: as the config pack of the app the words came through says, never longer than the "
                + "gateway's own, and fixed when the request is made (build order step 62)")
        void expiryFromTheDoor() {
            java.util.Map<String, java.util.Map<String, Integer>> byDoor = new java.util.HashMap<>();
            byDoor.put("agent-console", java.util.Map.of("read-request-lifetime", 10,
                    "change-request-lifetime", 2));
            IntentProperties props = new IntentProperties();
            store.setLimits(com.ws.wsAgenticSecurityGateway.intent.limit.RequestLimits.from((tenant, door) ->
                    byDoor.containsKey(door) ? com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits.of(props,
                            byDoor.get(door)) : null, props));
            TaskRef read = store.create(newTask("t-read"), NOW);
            TaskRef write = store.create(newTask("t-write", "buy 10 aaa", writeSpec()), NOW);
            assertThat(lifetime(read)).isEqualTo(600);
            assertThat(lifetime(write)).isEqualTo(120);
            assertThat(rows.get(read.id()).getExpiresAt())
                    .isEqualTo(LocalDateTime.ofInstant(NOW.plusSeconds(600), ZoneOffset.UTC));
            byDoor.put("agent-console", java.util.Map.of("read-request-lifetime", 1));
            assertThat(lifetime(read)).as("a request's lifetime never changes once made").isEqualTo(600);
            byDoor.put("agent-console", java.util.Map.of("read-request-lifetime", 99));
            assertThat(lifetime(store.create(newTask("t-long"), NOW))).as("never longer than the gateway's own")
                    .isEqualTo(900);
        }

        @Test
        @DisplayName("a new task gets fresh per-task state")
        void registersState() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            assertThat(states.get(ref.id(), NOW).isKnown()).isTrue();
            assertThat(states.get(ref.id(), NOW).outsideContentRead()).isFalse();
        }

        @Test
        @DisplayName("a fallback task (model down) needs no targets and is stored like any other")
        void fallbackTask() {
            TaskSpec fallback = TaskFixtures.spec(TaskMode.READ, true, List.of(), null, null, false, null,
                    new CaptureInfo(CaptureMethod.FALLBACK, "model-down", null, null, null, "v1"));
            TaskRef ref = store.create(newTask("turn-fb", WORDS, fallback), NOW);
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.VALID);
        }
    }

    // ── one task per turn ────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("one task per turn")
    class PerTurn {

        @Test
        @DisplayName("same turn, same words → the same task, nothing new stored")
        void sameTurnSameWords() {
            TaskRef first = store.create(newTask("turn-1"), NOW);
            TaskRef again = store.create(newTask("turn-1"), NOW.plusSeconds(5));
            assertThat(again).isEqualTo(first);
            assertThat(saves.get()).isEqualTo(1);
            assertThat(store.findForTurn("tenant-a", "sub-1", "agent-console", "turn-1", WORDS)).contains(first);
        }

        @Test
        @DisplayName("same turn, different words → refused (the console sends the same words for the whole turn)")
        void sameTurnDifferentWords() {
            store.create(newTask("turn-1"), NOW);
            assertThatThrownBy(() -> store.create(newTask("turn-1", "something else entirely", fallbackSpec()), NOW))
                    .isInstanceOf(TaskStore.TaskConflictException.class);
            assertThatThrownBy(() -> store.findForTurn("tenant-a", "sub-1", "agent-console", "turn-1", "other words"))
                    .isInstanceOf(TaskStore.TaskConflictException.class);
        }

        @Test
        @DisplayName("no task yet for this turn → nothing found")
        void noTaskYet() {
            assertThat(store.findForTurn("tenant-a", "sub-1", "agent-console", "turn-9", WORDS)).isEmpty();
        }

        @Test
        @DisplayName("two calls in the same turn racing to create: the loser gets the winner's task")
        void raceLoserGetsWinner() {
            TaskRef winner = store.create(newTask("turn-1"), NOW);
            // Simulate the race: the lookup misses, then the insert hits the unique key.
            doReturn(Optional.empty(), Optional.of(rows.get(winner.id())))
                    .when(repository).findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(anyString(), anyString(),
                            anyString(), anyString());
            doThrow(new DataIntegrityViolationException("duplicate key")).when(repository).save(any());
            assertThat(store.create(newTask("turn-1"), NOW)).isEqualTo(winner);
        }

        private TaskSpec fallbackSpec() {
            return TaskFixtures.spec(TaskMode.READ, true, List.of(), null, null, false, null,
                    new CaptureInfo(CaptureMethod.FALLBACK, "model-down", null, null, null, "v1"));
        }
    }

    // ── check ────────────────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("check")
    class Check {

        @Test
        @DisplayName("a fresh task, the right token, person and tenant → VALID")
        void valid() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            TaskCheck c = check(ref);
            assertThat(c.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(c.isValid()).isTrue();
            assertThat(c.task().id()).isEqualTo(ref.id());
        }

        @Test
        @DisplayName("no task id, or an unknown one → NONE")
        void none() {
            assertThat(store.check(null, "x", "sub-1", "i", "tenant-a", NOW, false).result())
                    .isEqualTo(TaskCheck.Result.NONE);
            assertThat(store.check(UUID.randomUUID(), "x", "sub-1", "i", "tenant-a", NOW, false).result())
                    .isEqualTo(TaskCheck.Result.NONE);
        }

        @Test
        @DisplayName("stored bytes edited → EDITED")
        void editedBytes() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            IntentTaskEntity row = rows.get(ref.id());
            row.setTaskJson(row.getTaskJson().replace("\"AAA\"", "\"ZZZ\""));
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.EDITED);
        }

        @Test
        @DisplayName("bytes edited AND the stored fingerprint rewritten to match → still caught: the status seal binds "
                + "the fingerprint (step 57), and the token holds the original")
        void editedWithRewrittenFingerprint() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            IntentTaskEntity row = rows.get(ref.id());
            row.setTaskJson(row.getTaskJson().replace("\"AAA\"", "\"ZZZ\""));
            row.setTaskS256(CanonicalJson.s256(row.getTaskJson().getBytes(StandardCharsets.UTF_8)));
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.EDITED);
            // Even with a seal made for the new fingerprint (only the gateway's key could), the token still holds the
            // original, so the step can't use it.
            sealAsTheGateway(row);
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.TOKEN_MISMATCH);
        }

        @Test
        @DisplayName("a token carrying another fingerprint, or none → TOKEN_MISMATCH")
        void tokenMismatch() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            assertThat(store.check(ref.id(), CanonicalJson.s256("other"), "sub-1", "https://idp.example/realms/r",
                    "tenant-a", NOW, false).result()).isEqualTo(TaskCheck.Result.TOKEN_MISMATCH);
            assertThat(store.check(ref.id(), null, "sub-1", "https://idp.example/realms/r",
                    "tenant-a", NOW, false).result()).isEqualTo(TaskCheck.Result.TOKEN_MISMATCH);
        }

        @Test
        @DisplayName("hash-consistent bytes that aren't a task, or another task's bytes swapped in → EDITED")
        void consistentButWrongBytes() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            IntentTaskEntity row = rows.get(ref.id());

            row.setTaskJson("{}");
            row.setTaskS256(CanonicalJson.s256("{}"));
            assertThat(store.check(ref.id(), row.getTaskS256(), "sub-1", "https://idp.example/realms/r",
                    "tenant-a", NOW, false).result()).isEqualTo(TaskCheck.Result.EDITED);

            TaskRef other = store.create(newTask("turn-2"), NOW);
            IntentTaskEntity otherRow = rows.get(other.id());
            row.setTaskJson(otherRow.getTaskJson());
            row.setTaskS256(otherRow.getTaskS256());
            assertThat(store.check(ref.id(), other.s256(), "sub-1", "https://idp.example/realms/r",
                    "tenant-a", NOW, false).result()).isEqualTo(TaskCheck.Result.EDITED);
        }

        @Test
        @DisplayName("a stopped task → STOPPED; stopping twice changes nothing the second time")
        void stopped() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            assertThat(store.stop(ref.id(), "loop", NOW)).isTrue();
            assertThat(store.stop(ref.id(), "loop again", NOW)).isFalse();
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.STOPPED);
            assertThat(rows.get(ref.id()).getStatusReason()).isEqualTo("loop");
        }

        @Test
        @DisplayName("M0b: why a task was stopped is carried with it, so screens and records can say why")
        void stopCodeCarried() {
            TaskRef off = store.create(newTask("turn-1"), NOW);
            assertThat(store.stop(off.id(), TaskStore.STOP_INTENT_OFF, NOW)).isTrue();
            TaskCheck c = check(off);
            assertThat(c.result()).isEqualTo(TaskCheck.Result.STOPPED);
            assertThat(c.task().stopCode()).isEqualTo(TaskStore.STOP_INTENT_OFF);
            assertThat(c.task().stoppedForIntentOff()).isTrue();
            assertThat(store.findOwnTurn("tenant-a", "sub-1", "https://idp.example/realms/r", "agent-console", "turn-1"))
                    .hasValueSatisfying(t -> assertThat(t.stoppedForIntentOff()).isTrue());

            TaskRef loop = store.create(newTask("turn-2"), NOW);
            store.stop(loop.id(), TaskStore.STOP_LOOP, NOW);
            assertThat(check(loop).task().stoppedForIntentOff()).isFalse();
            assertThat(check(store.create(newTask("turn-3"), NOW)).task().stoppedForIntentOff()).isFalse();
        }

        @Test
        @DisplayName("any status other than ACTIVE stops the task")
        void unknownStatusStops() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            rows.get(ref.id()).setStatus("WHATEVER");
            sealAsTheGateway(rows.get(ref.id()));
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.STOPPED);
            rows.get(ref.id()).setStatus("REVOKED");
            sealAsTheGateway(rows.get(ref.id()));
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.REVOKED);
        }

        @Test
        @DisplayName("step 70: a request starts its record of answers about values to add when it is made: no answer "
                + "yet, its end sealed with the request's own key")
        void answersRecordStartsWithTheRequest() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            IntentTaskEntity row = rows.get(ref.id());
            assertThat(row.getGrantsCount()).isZero();
            assertThat(row.getGrantsHead()).isNull();
            assertThat(row.getGrantsSeal()).isEqualTo(GrantChain.end(crypto, row.getKeyId(), ref.id(), 0, null));
            assertThat(GrantChain.check(crypto, row.getKeyId(), ref.id(), new GrantChain.End(row.getGrantsCount(),
                    row.getGrantsHead(), row.getGrantsSeal()), java.util.List.of()).intact()).isTrue();
            assertThat(GrantChain.check(crypto, row.getKeyId(), UUID.randomUUID(), new GrantChain.End(
                    row.getGrantsCount(), row.getGrantsHead(), row.getGrantsSeal()), java.util.List.of()).intact())
                    .as("another request's end").isFalse();
        }

        @Test
        @DisplayName("step 57: a task is sealed with its status when it is made; a stop seals the new status")
        void statusSealedFromTheStart() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            IntentTaskEntity row = rows.get(ref.id());
            assertThat(row.getStatusSeal()).hasSize(43);
            assertThat(row.getStatusKeyId()).isEqualTo(row.getKeyId());
            assertThat(TaskStatusSeal.matches(crypto, row)).isTrue();
            assertThat(store.stop(ref.id(), TaskStore.STOP_PERSON, NOW)).isTrue();
            assertThat(row.getStatus()).isEqualTo("STOPPED");
            assertThat(TaskStatusSeal.matches(crypto, row)).isTrue();
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.STOPPED);
            assertThat(store.stop(ref.id(), TaskStore.STOP_PERSON, NOW)).isFalse(); // stopped once only
        }

        @Test
        @DisplayName("step 57: a stopped task set open again by hand (status, why or when) is refused as changed, and "
                + "so is a task whose seal was taken away")
        void statusChangedByHandIsRefused() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            IntentTaskEntity row = rows.get(ref.id());
            assertThat(store.stop(ref.id(), TaskStore.STOP_ADMIN, NOW)).isTrue();
            row.setStatus("ACTIVE");
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.EDITED);
            // Every part of the status is sealed: put the status back and change only why, or only when.
            row.setStatus("STOPPED");
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.STOPPED);
            row.setStatusReason("something else");
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.EDITED);
            row.setStatusReason(TaskStore.STOP_ADMIN);
            row.setStatusChangedAt(row.getStatusChangedAt().plusSeconds(1));
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.EDITED);
            TaskRef other = store.create(newTask("turn-2"), NOW);
            rows.get(other.id()).setStatusSeal(null);
            assertThat(check(other).result()).isEqualTo(TaskCheck.Result.EDITED);
            TaskRef third = store.create(newTask("turn-3"), NOW);
            rows.get(third.id()).setStatusKeyId("dk-20990101-unknown0");
            assertThat(check(third).result()).isEqualTo(TaskCheck.Result.EDITED);
        }

        @Test
        @DisplayName("a different person, or the same name from another sign-in provider → WRONG_OWNER")
        void wrongOwner() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            assertThat(store.check(ref.id(), ref.s256(), "sub-2", "https://idp.example/realms/r", "tenant-a",
                    NOW, false).result()).isEqualTo(TaskCheck.Result.WRONG_OWNER);
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", "https://other-idp/realms/r", "tenant-a",
                    NOW, false).result()).isEqualTo(TaskCheck.Result.WRONG_OWNER);
            assertThat(store.check(ref.id(), ref.s256(), null, null, "tenant-a",
                    NOW, false).result()).isEqualTo(TaskCheck.Result.WRONG_OWNER);
        }

        @Test
        @DisplayName("another tenant → WRONG_TENANT")
        void wrongTenant() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", "https://idp.example/realms/r", "tenant-b",
                    NOW, false).result()).isEqualTo(TaskCheck.Result.WRONG_TENANT);
        }

        @Test
        @DisplayName("at or after its expiry → EXPIRED, unless an approval is being run")
        void expired() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            Instant exp = NOW.plusSeconds(900);
            String idp = "https://idp.example/realms/r";
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", idp, "tenant-a", exp.minusSeconds(1), false)
                    .result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", idp, "tenant-a", exp, false).result())
                    .isEqualTo(TaskCheck.Result.EXPIRED);
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", idp, "tenant-a", exp.plusSeconds(60), true)
                    .result()).isEqualTo(TaskCheck.Result.VALID);
        }

        @Test
        @DisplayName("step 71: a turn finishing the answer may use the request past its end until the given time, "
                + "never shorter than its own life")
        void usableUntil() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            Instant exp = NOW.plusSeconds(900);
            String idp = "https://idp.example/realms/r";
            Instant until = exp.plusSeconds(120);
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", idp, "tenant-a", exp.plusSeconds(119), false, until)
                    .result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", idp, "tenant-a", until, false, until).result())
                    .isEqualTo(TaskCheck.Result.EXPIRED);
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", idp, "tenant-a", exp, false, NOW.plusSeconds(10))
                    .result()).as("an earlier time doesn't shorten it").isEqualTo(TaskCheck.Result.EXPIRED);
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", idp, "tenant-a", exp.minusSeconds(1), false,
                    NOW.plusSeconds(10)).result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", idp, "tenant-a", exp, false, null).result())
                    .isEqualTo(TaskCheck.Result.EXPIRED);
        }

        @Test
        @DisplayName("expiry is read from the fingerprinted bytes: editing the plain expiry column extends nothing")
        void expiryFromBytes() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            rows.get(ref.id()).setExpiresAt(LocalDateTime.ofInstant(NOW.plusSeconds(86400), ZoneOffset.UTC));
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", "https://idp.example/realms/r", "tenant-a",
                    NOW.plusSeconds(1000), false).result()).isEqualTo(TaskCheck.Result.EXPIRED);
        }

        @Test
        @DisplayName("an expired task in the same turn stays expired: the turn can't be refreshed with a new task")
        void expiredTurnNotRefreshed() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            assertThat(store.create(newTask("turn-1"), NOW.plusSeconds(3600))).isEqualTo(ref);
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", "https://idp.example/realms/r", "tenant-a",
                    NOW.plusSeconds(3600), false).result()).isEqualTo(TaskCheck.Result.EXPIRED);
        }
    }

    // ── input checks ─────────────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("input checks")
    class Inputs {

        @Test
        @DisplayName("tenant, owner, sign-in provider, console client and turn are required")
        void requiredIdentity() {
            TaskSpec s = readSpec();
            String idp = "https://idp.example/realms/r";
            assertBad(new NewTask(" ", "sub-1", idp, "agent-console", null, null, "t", WORDS, s, null));
            assertBad(new NewTask("tenant-a", null, idp, "agent-console", null, null, "t", WORDS, s, null));
            assertBad(new NewTask("tenant-a", "sub-1", "", "agent-console", null, null, "t", WORDS, s, null));
            assertBad(new NewTask("tenant-a", "sub-1", idp, null, null, null, "t", WORDS, s, null));
            assertBad(new NewTask("tenant-a", "sub-1", idp, "agent-console", null, null, null, WORDS, s, null));
        }

        @Test
        @DisplayName("turn id: at most 64 plain characters, no spaces")
        void turnId() {
            assertBad(newTask("turn 1"));
            assertBad(newTask("t".repeat(65)));
            assertThat(store.create(newTask("t".repeat(64)), NOW)).isNotNull();
        }

        @Test
        @DisplayName("words: required, and at most 4 KB")
        void words() {
            assertBad(newTask("t", "   ", readSpec()));
            assertBad(newTask("t", "x".repeat(4097), readSpec()));
        }

        @Test
        @DisplayName("every value must point at real characters of the words")
        void spans() {
            assertBad(newTask("t", WORDS, specWithTarget(new TaskTarget("AAA", -1, 3, TaskTarget.Provenance.LITERAL))));
            assertBad(newTask("t", WORDS, specWithTarget(new TaskTarget("AAA", 5, 5, TaskTarget.Provenance.LITERAL))));
            assertBad(newTask("t", WORDS, specWithTarget(
                    new TaskTarget("AAA", 0, WORDS.length() + 1, TaskTarget.Provenance.LITERAL))));
            assertBad(newTask("t", WORDS, specWithTarget(new TaskTarget(" ", 0, 3, TaskTarget.Provenance.LITERAL))));
            assertBad(newTask("t", WORDS, specWithTarget(new TaskTarget("AAA", 0, 3, null))));
        }

        @Test
        @DisplayName("the typed task needs what each part does and capture details; a fallback must say why")
        void typedTask() {
            assertBad(newTask("t", WORDS, null));
            assertBad(newTask("t", WORDS, new TaskSpec(List.of(new Clause(null, null, Clause.Polarity.DO,
                    Clause.Mood.PLAIN, List.of(), null, null, null, null, List.of(), List.of(), null, null)), List.of(),
                    List.of(), List.of(), model())));
            assertBad(newTask("t", WORDS, TaskFixtures.spec(TaskMode.READ, false, List.of(), null, null, false, null, null)));
            assertBad(newTask("t", WORDS, TaskFixtures.spec(TaskMode.READ, true, List.of(), null, null, false, null,
                    new CaptureInfo(CaptureMethod.FALLBACK, " ", null, null, null, "v1"))));
            assertBad(newTask("t", WORDS, TaskFixtures.spec(TaskMode.READ, false, List.of(), null, null, false, null,
                    new CaptureInfo(CaptureMethod.MODEL, null, null, null, null, "v1"))));
        }

        private TaskSpec specWithTarget(TaskTarget t) {
            return TaskFixtures.spec(TaskMode.READ, false, List.of(t), null, null, false, null, model());
        }

        private void assertBad(NewTask task) {
            assertThatThrownBy(() -> store.create(task, NOW)).isInstanceOf(IllegalArgumentException.class);
        }
    }

    // ── piece 13: the owner first, and the person's own turn for their screens ──────────────────────────

    @Nested
    @DisplayName("piece 13")
    class Piece13 {

        private static final String IDP = "https://idp.example/realms/r";

        @Test
        @DisplayName("a stopped task checked by someone else → WRONG_OWNER (the owner is checked before the status)")
        void ownerBeforeStatus() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            store.stop(ref.id(), "loop", NOW);
            assertThat(store.check(ref.id(), ref.s256(), "sub-2", IDP, "tenant-a", NOW, false).result())
                    .isEqualTo(TaskCheck.Result.WRONG_OWNER);
            assertThat(store.check(ref.id(), ref.s256(), "sub-1", IDP, "tenant-b", NOW, false).result())
                    .isEqualTo(TaskCheck.Result.WRONG_TENANT);
            assertThat(check(ref).result()).as("the owner still sees it stopped").isEqualTo(TaskCheck.Result.STOPPED);
        }

        @Test
        @DisplayName("findOwnTurn: the owner's own turn, read from verified bytes")
        void ownTurn() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            Optional<com.ws.wsAgenticSecurityGateway.intent.model.StoredTask> t =
                    store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", "turn-1");
            assertThat(t).isPresent();
            assertThat(t.get().id()).isEqualTo(ref.id());
            assertThat(t.get().envelope().task().targets().get(0).value()).isEqualTo("AAA");
            assertThat(t.get().status()).isEqualTo("ACTIVE");
        }

        @Test
        @DisplayName("findOwnTurn: nothing for another person, provider, tenant, front door, or a bad turn id")
        void notOwnTurn() {
            store.create(newTask("turn-1"), NOW);
            assertThat(store.findOwnTurn("tenant-a", "sub-2", IDP, "agent-console", "turn-1")).isEmpty();
            assertThat(store.findOwnTurn("tenant-a", "sub-1", "https://other/realms/r", "agent-console", "turn-1"))
                    .isEmpty();
            assertThat(store.findOwnTurn("tenant-b", "sub-1", IDP, "agent-console", "turn-1")).isEmpty();
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "other-console", "turn-1")).isEmpty();
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", "turn-2")).isEmpty();
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", "turn 1")).isEmpty();
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", "t".repeat(65))).isEmpty();
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", null)).isEmpty();
            assertThat(store.findOwnTurn(null, "sub-1", IDP, "agent-console", "turn-1")).isEmpty();
        }

        @Test
        @DisplayName("findOwnTurn: nothing when the stored bytes were changed, even with a rewritten fingerprint")
        void editedTurn() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            IntentTaskEntity row = rows.get(ref.id());
            row.setTaskJson(row.getTaskJson().replace("AAA", "BBB"));
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", "turn-1")).isEmpty();
            row.setTaskS256(CanonicalJson.s256(row.getTaskJson()));
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", "turn-1"))
                    .as("consistent bytes still have to parse and match: this edit keeps them a valid task")
                    .isPresent();
            row.setTaskJson(row.getTaskJson().replace("sub-1", "sub-9"));
            row.setTaskS256(CanonicalJson.s256(row.getTaskJson()));
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", "turn-1"))
                    .as("the owner is read from the bytes, not the column").isEmpty();
        }

        @Test
        @DisplayName("step 13, findInTenant: an admin's tenant's request, read from verified bytes, whatever its status")
        void inTenant() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            Optional<com.ws.wsAgenticSecurityGateway.intent.model.StoredTask> t = store.findInTenant("tenant-a", ref.id());
            assertThat(t).isPresent();
            assertThat(t.get().id()).isEqualTo(ref.id());
            assertThat(t.get().status()).isEqualTo("ACTIVE");
            assertThat(t.get().envelope().task().targets().get(0).value()).isEqualTo("AAA");
            store.stop(ref.id(), TaskStore.STOP_ADMIN, NOW);
            assertThat(store.findInTenant("tenant-a", ref.id()))
                    .hasValueSatisfying(s -> assertThat(s.status()).isNotEqualTo("ACTIVE"));
        }

        @Test
        @DisplayName("step 13, findInTenant: nothing for another tenant (by the column or by the bytes), an unknown id, "
                + "or changed bytes")
        void notInTenant() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            assertThat(store.findInTenant("tenant-b", ref.id())).isEmpty();
            assertThat(store.findInTenant(null, ref.id())).isEmpty();
            assertThat(store.findInTenant(" ", ref.id())).isEmpty();
            assertThat(store.findInTenant("tenant-a", UUID.randomUUID())).isEmpty();
            assertThat(store.findInTenant("tenant-a", null)).isEmpty();

            IntentTaskEntity row = rows.get(ref.id());
            row.setWsTenantName("tenant-b");
            assertThat(store.findInTenant("tenant-b", ref.id())).as("the bytes still say tenant-a").isEmpty();
            assertThat(store.findInTenant("tenant-a", ref.id())).as("the row says tenant-b").isEmpty();
            row.setWsTenantName("tenant-a");

            row.setTaskJson(row.getTaskJson().replace("AAA", "BBB"));
            assertThat(store.findInTenant("tenant-a", ref.id())).as("changed bytes").isEmpty();
            row.setTaskJson(row.getTaskJson().replace("tenant-a", "tenant-c"));
            row.setTaskS256(CanonicalJson.s256(row.getTaskJson()));
            assertThat(store.findInTenant("tenant-a", ref.id())).as("re-fingerprinted bytes of another tenant").isEmpty();
        }

        @Test
        @DisplayName("step 24, findOwnTurns: the person's own requests for several turns at once, by turn, each checked "
                + "as findOwnTurn checks one; a changed one is left out")
        void ownTurns() {
            TaskRef one = store.create(newTask("turn-1"), NOW);
            TaskRef two = store.create(newTask("turn-2"), NOW);
            TaskRef three = store.create(newTask("turn-3"), NOW);
            IntentTaskEntity changed = rows.get(three.id());
            changed.setTaskJson(changed.getTaskJson().replace("AAA", "BBB"));

            Map<String, com.ws.wsAgenticSecurityGateway.intent.model.StoredTask> found = store.findOwnTurns("tenant-a",
                    "sub-1", IDP, "agent-console", List.of("turn-1", "turn-2", "turn-3", "turn-4", "turn-1"));

            assertThat(found).containsOnlyKeys("turn-1", "turn-2");
            assertThat(found.get("turn-1").id()).isEqualTo(one.id());
            assertThat(found.get("turn-2").id()).isEqualTo(two.id());
            assertThat(found.get("turn-2").status()).isEqualTo("ACTIVE");
        }

        @Test
        @DisplayName("step 24, findOwnTurns: nothing for another person, provider, tenant or front door; bad turn ids are "
                + "never looked up; nothing asked, nothing read")
        void notOwnTurns() {
            store.create(newTask("turn-1"), NOW);
            List<String> turns = List.of("turn-1");
            assertThat(store.findOwnTurns("tenant-a", "sub-2", IDP, "agent-console", turns)).isEmpty();
            assertThat(store.findOwnTurns("tenant-a", "sub-1", "https://other/realms/r", "agent-console", turns))
                    .as("the provider is read from the bytes").isEmpty();
            assertThat(store.findOwnTurns("tenant-b", "sub-1", IDP, "agent-console", turns)).isEmpty();
            assertThat(store.findOwnTurns("tenant-a", "sub-1", IDP, "other-console", turns)).isEmpty();
            assertThat(store.findOwnTurns(null, "sub-1", IDP, "agent-console", turns)).isEmpty();
            assertThat(store.findOwnTurns("tenant-a", "sub-1", IDP, "agent-console", null)).isEmpty();

            org.mockito.Mockito.clearInvocations(repository);
            assertThat(store.findOwnTurns("tenant-a", "sub-1", IDP, "agent-console",
                    java.util.Arrays.asList("turn 1", "t".repeat(65), null, ""))).isEmpty();
            assertThat(store.findOwnTurns("tenant-a", "sub-1", IDP, "agent-console", List.of())).isEmpty();
            org.mockito.Mockito.verify(repository, org.mockito.Mockito.never())
                    .findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnIdIn(any(), any(), any(), any());
        }
    }
    // ── Watch only (M0b step 7) ──────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("Watch only")
    class WatchOnly {

        private static final String IDP = "https://idp.example/realms/r";

        private NewTask captured(String turn, boolean watchOnly, String mode) {
            return new NewTask("tenant-a", "sub-1", IDP, "agent-console", "person@example.com", "person", turn, WORDS,
                    readSpec(), "trace-1", watchOnly, 412, mode);
        }

        @Test
        @DisplayName("a request captured in Watch only is stored marked, with how long the capture took and in which "
                + "state; its first On step still has the mark to clear")
        void capturedInWatch() {
            TaskRef ref = store.create(captured("turn-w", true, "WATCH"), NOW);

            IntentTaskEntity row = rows.get(ref.id());
            assertThat(row.isWatchOnly()).isTrue();
            assertThat(row.getCaptureMs()).isEqualTo(412);
            assertThat(row.getCaptureMode()).isEqualTo("WATCH");
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", "turn-w")).get()
                    .satisfies(t -> assertThat(t.watchOnly()).isTrue());
            assertThat(states.get(ref.id(), NOW).firstEnforcedUse()).as("left for the first On step").isTrue();
        }

        @Test
        @DisplayName("a request captured in On has no mark, and nothing for an On step to clear")
        void capturedInOn() {
            TaskRef ref = store.create(captured("turn-o", false, "ON"), NOW);

            assertThat(rows.get(ref.id()).isWatchOnly()).isFalse();
            assertThat(rows.get(ref.id()).getCaptureMode()).isEqualTo("ON");
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", "turn-o")).get()
                    .satisfies(t -> assertThat(t.watchOnly()).isFalse());
            assertThat(states.get(ref.id(), NOW).firstEnforcedUse()).isFalse();
            assertThat(store.create(newTask("turn-old"), NOW)).as("the older form stores no mark")
                    .satisfies(r -> assertThat(rows.get(r.id()).isWatchOnly()).isFalse());
        }

        @Test
        @DisplayName("clearing the mark: true only when a row changed; never throws")
        void markEnforced() {
            UUID id = UUID.randomUUID();
            when(repository.markEnforced(id)).thenReturn(1, 0);
            assertThat(store.markEnforced(id)).isTrue();
            assertThat(store.markEnforced(id)).as("already cleared").isFalse();

            UUID broken = UUID.randomUUID();
            when(repository.markEnforced(broken)).thenThrow(new IllegalStateException("db down"));
            assertThat(store.markEnforced(broken)).isFalse();
            assertThat(store.markEnforced(null)).isFalse();
        }
    }

    // ── build order step 64: format 2, each part of the request ──────────────────────────────────────────

    @Nested
    @DisplayName("step 64: the request as its parts")
    class Format2 {

        /** Words naming every kind of value one request may hold, at known places. */
        private static final String ALL_WORDS =
                "rebook AI 202 up to EUR 300 today to 18:30, not BA 117, send me and the crew, all open tickets";

        private int at(String what) {
            int i = ALL_WORDS.indexOf(what);
            if (i < 0) {
                throw new IllegalArgumentException(what);
            }
            return i;
        }

        private TaskSlot slot(String value, String what) {
            return new TaskSlot(value, at(what), at(what) + what.length());
        }

        private TaskTarget target(String value) {
            return new TaskTarget(value, at(value), at(value) + value.length(), TaskTarget.Provenance.LITERAL);
        }

        private Clause change(TaskSlot direction, Money amount, List<Clause.NewValue> newValues) {
            return new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.PLAIN,
                    List.of(target("AI 202")), direction, amount, null, slot("today", "today"), newValues, List.of(),
                    null, null);
        }

        private Clause read(TaskSlot scope) {
            return new Clause("look-up", Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.QUESTION, List.of(),
                    null, null, null, null, List.of(), List.of(), null, scope);
        }

        private Clause send(List<TaskSlot> to, TaskSlot audience) {
            return new Clause(null, Clause.Effect.SEND, Clause.Polarity.DO_NOT, Clause.Mood.CONDITION,
                    List.of(target("AI 202")), null, null, null, null, List.of(), to, audience, null);
        }

        private Money upTo300() {
            return new Money("EUR", 30000L, Money.Op.LE, at("EUR 300"), at("EUR 300") + 7);
        }

        private TaskSpec full() {
            return new TaskSpec(List.of(
                    change(slot("UP", "rebook"), upTo300(),
                            List.of(new Clause.NewValue("AI 202", "18:30", at("18:30"), at("18:30") + 5))),
                    send(List.of(slot("me", "me")), slot("the crew", "the crew")),
                    read(slot("all open tickets", "all open tickets"))),
                    List.of(new ExcludedValue("target", "BA 117", at("BA 117"), at("BA 117") + 6)),
                    List.of(upTo300()), List.of(OfferCause.UNNAMED, OfferCause.COMPARISON), model());
        }

        private TaskSpec with(Clause... parts) {
            return new TaskSpec(List.of(parts), List.of(), List.of(), List.of(), model());
        }

        private void bad(TaskSpec spec, String message) {
            assertThatThrownBy(() -> store.create(newTask("t64", ALL_WORDS, spec), NOW))
                    .isInstanceOf(IllegalArgumentException.class).hasMessageContaining(message);
        }

        @Test
        @DisplayName("step 68: a part asked on a condition keeps the person's conditions and reads back exactly")
        void conditionsKept() {
            Clause onIt = new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.CONDITION,
                    List.of(target("AI 202")), null, null, null, null, List.of(), List.of(), null, null,
                    List.of(slot("today to 18:30", "today to 18:30"), slot("up to EUR 300", "up to EUR 300")));
            TaskSpec spec = with(onIt);
            TaskRef ref = store.create(newTask("t68", ALL_WORDS, spec), NOW);
            TaskCheck c = check(ref);
            assertThat(c.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(c.task().envelope().task()).isEqualTo(spec);
            assertThat(c.task().envelope().task().clauses().get(0).conditions()).extracting(TaskSlot::value)
                    .containsExactly("today to 18:30", "up to EUR 300");
            assertThat(rows.get(ref.id()).getTaskJson()).contains("\"conditions\":[{\"end\":");
        }

        private Clause changeOf(Clause.Effect effect, TaskSlot exactly, TaskSlot most) {
            return new Clause(null, effect, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(target("AI 202")), null,
                    null, exactly, null, List.of(), List.of(), null, null, List.of(), most);
        }

        @Test
        @DisplayName("the most a change may be for is kept and reads back exactly; a part without one leaves it out of "
                + "its bytes and reads back as having none")
        void limitKept() {
            TaskSlot upTo = slot("300", "300");
            TaskSpec spec = with(changeOf(Clause.Effect.CHANGE, null, upTo));
            TaskRef ref = store.create(newTask("t115", ALL_WORDS, spec), NOW);
            TaskCheck c = check(ref);
            assertThat(c.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(c.task().envelope().task()).isEqualTo(spec);
            assertThat(c.task().envelope().task().quantityMost()).isEqualTo(upTo);
            assertThat(rows.get(ref.id()).getTaskJson()).contains("\"quantityMost\":{\"end\":");
            TaskRef without = store.create(newTask("t115-2", ALL_WORDS,
                    with(changeOf(Clause.Effect.CHANGE, upTo, null))), NOW);
            assertThat(rows.get(without.id()).getTaskJson()).doesNotContain("quantityMost");
            TaskCheck none = check(without);
            assertThat(none.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(none.task().envelope().task().quantityMost()).isNull();
        }

        @Test
        @DisplayName("the most is only a change's, never beside an exact number, and is the person's own words")
        void limitChecked() {
            TaskSlot upTo = slot("300", "300");
            String only = "Only a change with no exact quantity has the most it may be for";
            bad(with(changeOf(Clause.Effect.READ, null, upTo)), only);
            bad(with(changeOf(Clause.Effect.SEND, null, upTo)), only);
            bad(with(changeOf(Clause.Effect.CHANGE, upTo, upTo)), only);
            bad(with(changeOf(Clause.Effect.CHANGE, null, new TaskSlot("300", 0, 9_999))), "limit on how many");
        }

        @Test
        @DisplayName("step 68: conditions only on a part asked to be done on a condition, at most five, each the "
                + "person's own words, where they wrote them")
        void conditionsChecked() {
            TaskSlot today = slot("today to 18:30", "today to 18:30");
            bad(with(new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(), null,
                    null, null, null, List.of(), List.of(), null, null, List.of(today))),
                    "Only a part asked on a condition has conditions");
            bad(with(new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.QUESTION, List.of(),
                    null, null, null, null, List.of(), List.of(), null, null, List.of(today))),
                    "Only a part asked on a condition has conditions");
            bad(with(new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO_NOT, Clause.Mood.CONDITION,
                    List.of(), null, null, null, null, List.of(), List.of(), null, null, List.of(today))),
                    "Only a part asked on a condition has conditions");
            bad(with(new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.CONDITION, List.of(),
                    null, null, null, null, List.of(), List.of(), null, null,
                    java.util.Collections.nCopies(Clause.MOST_CONDITIONS + 1, today))), "at most 5 conditions");
            bad(with(new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.CONDITION, List.of(),
                    null, null, null, null, List.of(), List.of(), null, null, List.of(new TaskSlot(" ", 0, 1)))),
                    "Every condition needs its words");
            bad(with(new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.CONDITION, List.of(),
                    null, null, null, null, List.of(), List.of(), null, null,
                    List.of(new TaskSlot("x".repeat(Clause.MOST_CONDITION_CHARS + 1), 0, 5)))),
                    "Every condition needs its words");
            bad(with(new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.CONDITION, List.of(),
                    null, null, null, null, List.of(), List.of(), null, null,
                    List.of(new TaskSlot("if", 0, ALL_WORDS.length() + 1)))), "The condition must point at");
        }

        @Test
        @DisplayName("step 68: a request stored before conditions existed reads as it was made, with none: it is not "
                + "taken for an edited one; bytes with conditions set to anything but a list are still refused")
        void storedBeforeConditions() {
            TaskSpec spec = full();
            TaskRef ref = store.create(newTask("t64", ALL_WORDS, spec), NOW);
            IntentTaskEntity row = rows.get(ref.id());
            String older = row.getTaskJson().replace("\"conditions\":[],", "");
            assertThat(older).doesNotContain("\"conditions\"");
            row.setTaskJson(older);
            row.setTaskS256(CanonicalJson.s256(older.getBytes(StandardCharsets.UTF_8)));
            sealAsTheGateway(row);
            TaskCheck c = store.check(ref.id(), row.getTaskS256(), "sub-1", "https://idp.example/realms/r",
                    "tenant-a", NOW, false);
            assertThat(c.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(c.task().envelope().task()).isEqualTo(spec);
            assertThat(row.getTaskJson()).as("the stored bytes are left as they were").isEqualTo(older);

            String wrong = older.replace("\"direction\":", "\"conditions\":\"if\",\"direction\":");
            row.setTaskJson(wrong);
            row.setTaskS256(CanonicalJson.s256(wrong.getBytes(StandardCharsets.UTF_8)));
            sealAsTheGateway(row);
            assertThat(store.check(ref.id(), row.getTaskS256(), "sub-1", "https://idp.example/realms/r", "tenant-a",
                    NOW, false).result()).isEqualTo(TaskCheck.Result.EDITED);
        }

        @Test
        @DisplayName("Build order step 74: a request keeps what of the person's message was typed, as counts, and reads "
                + "it back; one stored before then reads with nothing about it and isn't taken for an edited one; "
                + "counts of another shape are refused")
        void typedKept() {
            TaskSpec base = full();
            TypedWords typed = new TypedWords(TypedWords.Marks.MARKED, 20, 40, 2);
            TaskSpec spec = new TaskSpec(base.clauses(), base.excluded(), base.ceilings(), base.offer(),
                    base.capture().withTyped(typed));
            TaskRef ref = store.create(newTask("t74", ALL_WORDS, spec), NOW);
            IntentTaskEntity row = rows.get(ref.id());
            assertThat(row.getTaskJson())
                    .contains("\"typed\":{\"marks\":\"MARKED\",\"pasted\":40,\"pastedParts\":2,\"typed\":20}")
                    .doesNotContain("anyPasted");
            TaskCheck c = check(ref);
            assertThat(c.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(c.task().envelope().task()).isEqualTo(spec);

            TaskRef before = store.create(newTask("t74-old", ALL_WORDS, base), NOW);
            IntentTaskEntity old = rows.get(before.id());
            String older = old.getTaskJson().replace("\"typed\":null,", "");
            assertThat(older).doesNotContain("\"typed\"");
            old.setTaskJson(older);
            old.setTaskS256(CanonicalJson.s256(older.getBytes(StandardCharsets.UTF_8)));
            sealAsTheGateway(old);
            TaskCheck o = store.check(before.id(), old.getTaskS256(), "sub-1", "https://idp.example/realms/r",
                    "tenant-a", NOW, false);
            assertThat(o.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(o.task().envelope().task().capture().typed()).isNull();
            assertThat(old.getTaskJson()).as("the stored bytes are left as they were").isEqualTo(older);

            for (String odd : List.of("\"typed\":{\"marks\":\"MARKED\",\"pasted\":40,\"pastedParts\":0,\"typed\":20}",
                    "\"typed\":{\"marks\":\"NOT_MARKED\",\"pasted\":40,\"pastedParts\":1,\"typed\":20}",
                    "\"typed\":{\"marks\":\"SOMETIMES\",\"pasted\":40,\"pastedParts\":1,\"typed\":20}",
                    "\"typed\":\"all\"")) {
                String edited = row.getTaskJson().replace(
                        "\"typed\":{\"marks\":\"MARKED\",\"pasted\":40,\"pastedParts\":2,\"typed\":20}", odd);
                IntentTaskEntity copy = rows.get(ref.id());
                String kept = copy.getTaskJson();
                copy.setTaskJson(edited);
                copy.setTaskS256(CanonicalJson.s256(edited.getBytes(StandardCharsets.UTF_8)));
                sealAsTheGateway(copy);
                assertThat(store.check(ref.id(), copy.getTaskS256(), "sub-1", "https://idp.example/realms/r",
                        "tenant-a", NOW, false).result()).as(odd).isEqualTo(TaskCheck.Result.EDITED);
                copy.setTaskJson(kept);
                copy.setTaskS256(CanonicalJson.s256(kept.getBytes(StandardCharsets.UTF_8)));
                sealAsTheGateway(copy);
            }
        }

        @Test
        @DisplayName("a request with every kind of part and value is kept as it is and reads back exactly")
        void everyField() {
            TaskSpec spec = full();
            TaskRef ref = store.create(newTask("t64", ALL_WORDS, spec), NOW);
            TaskCheck c = check(ref);
            assertThat(c.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(c.task().envelope().task()).isEqualTo(spec);
            assertThat(rows.get(ref.id()).getTaskJson()).contains(TaskStore.FORMAT_MARK);
        }

        @Test
        @DisplayName("each part says what it does, whether it is asked, how, and names a config pack action")
        void partBasics() {
            Clause noPolarity = new Clause("rebook", Clause.Effect.READ, null, Clause.Mood.PLAIN, List.of(), null,
                    null, null, null, List.of(), List.of(), null, null);
            Clause noMood = new Clause("rebook", Clause.Effect.READ, Clause.Polarity.DO, null, List.of(), null, null,
                    null, null, List.of(), List.of(), null, null);
            Clause badAction = new Clause("Look Up", Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN,
                    List.of(), null, null, null, null, List.of(), List.of(), null, null);
            Clause noLists = new Clause("rebook", Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN, null,
                    null, null, null, null, List.of(), List.of(), null, null);
            bad(with(noPolarity), "says what it does");
            bad(with(noMood), "says what it does");
            bad(with(badAction), "config pack action name");
            bad(with(noLists), "values are missing");
            bad(new TaskSpec(null, List.of(), List.of(), List.of(), model()), "missing");
            bad(new TaskSpec(java.util.Collections.nCopies(TaskStore.MOST_PARTS + 1, read(null)), List.of(),
                    List.of(), List.of(), model()), "at most " + TaskStore.MOST_PARTS + " parts");
        }

        @Test
        @DisplayName("values belong to the parts that can have them: which way and new values only on a change, "
                + "recipients and groups only on a send, a scope only on a read")
        void valuesBelong() {
            Clause readWithWay = new Clause(null, Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN,
                    List.of(), slot("UP", "rebook"), null, null, null, List.of(), List.of(), null, null);
            Clause readWithNewValue = new Clause(null, Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN,
                    List.of(target("AI 202")), null, null, null, null,
                    List.of(new Clause.NewValue("AI 202", "18:30", at("18:30"), at("18:30") + 5)), List.of(), null,
                    null);
            Clause changeWithRecipient = new Clause(null, Clause.Effect.CHANGE, Clause.Polarity.DO,
                    Clause.Mood.PLAIN, List.of(), null, null, null, null, List.of(), List.of(slot("me", "me")), null,
                    null);
            Clause readWithGroup = new Clause(null, Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN,
                    List.of(), null, null, null, null, List.of(), List.of(), slot("the crew", "the crew"), null);
            Clause changeWithScope = new Clause(null, Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.PLAIN,
                    List.of(), null, null, null, null, List.of(), List.of(), null, slot("all", "all open tickets"));
            bad(with(readWithWay), "Only a change goes one way");
            bad(with(readWithNewValue), "Only a change asks for new values");
            bad(with(changeWithRecipient), "Only a send goes to someone");
            bad(with(readWithGroup), "Only a send goes to someone");
            bad(with(changeWithScope), "Only a read covers");
        }

        @Test
        @DisplayName("a new value is for one of its part's own targets; every value points at the person's words")
        void newValuesAndSpans() {
            bad(with(change(null, null, List.of(new Clause.NewValue("BA 117", "18:30", at("18:30"), at("18:30") + 5)))),
                    "one of its part's targets");
            bad(with(change(null, null, List.of(new Clause.NewValue("AI 202", " ", at("18:30"), at("18:30") + 5)))),
                    "one of its part's targets");
            bad(with(change(null, null, List.of(new Clause.NewValue("AI 202", "18:30", 0, ALL_WORDS.length() + 1)))),
                    "must point at characters");
            bad(with(send(List.of(new TaskSlot("me", -1, 2)), null)), "must point at characters");
            bad(with(send(java.util.Arrays.asList((TaskSlot) null), null)), "needs a value");
        }

        @Test
        @DisplayName("an amount has a currency the gateway knows and a whole, non-negative number of its smallest "
                + "unit; the full amount has neither")
        void amounts() {
            int a = at("EUR 300");
            bad(with(change(null, new Money("XYZ", 100L, Money.Op.EQ, a, a + 7), List.of())), "currency");
            bad(with(change(null, new Money("eur", 100L, Money.Op.EQ, a, a + 7), List.of())), "currency");
            bad(with(change(null, new Money("EUR", -1L, Money.Op.LE, a, a + 7), List.of())), "smallest unit");
            bad(with(change(null, new Money("EUR", null, Money.Op.LE, a, a + 7), List.of())), "smallest unit");
            bad(with(change(null, new Money("EUR", 100L, Money.Op.FULL, a, a + 7), List.of())), "no number");
            bad(with(change(null, new Money("EUR", 100L, null, a, a + 7), List.of())), "how it was asked");
            bad(with(change(null, new Money("EUR", 100L, Money.Op.EQ, a, ALL_WORDS.length() + 9), List.of())),
                    "must point at characters");
            bad(new TaskSpec(List.of(read(null)), List.of(), java.util.Arrays.asList((Money) null), List.of(),
                    model()), "Every amount needs a value");
            store.create(newTask("t64-full", ALL_WORDS, with(change(null, new Money(null, null, Money.Op.FULL, a,
                    a + 7), List.of()))), NOW);
        }

        @Test
        @DisplayName("an excluded value names its part and a value; each reason to offer is named once")
        void excludedAndOffer() {
            int b = at("BA 117");
            bad(new TaskSpec(List.of(read(null)), List.of(new ExcludedValue("Target", "BA 117", b, b + 6)), List.of(),
                    List.of(), model()), "the part it is for");
            bad(new TaskSpec(List.of(read(null)), List.of(new ExcludedValue("target", " ", b, b + 6)), List.of(),
                    List.of(), model()), "the part it is for");
            bad(new TaskSpec(List.of(read(null)), List.of(), List.of(),
                    List.of(OfferCause.UNNAMED, OfferCause.UNNAMED), model()), "named once");
        }

        @Test
        @DisplayName("a request that couldn't be read has no parts and says so; one that was read has a part and "
                + "doesn't say it wasn't")
        void readOrNot() {
            CaptureInfo fallback = new CaptureInfo(CaptureMethod.FALLBACK, "unsure", null, null, null, "v1");
            bad(new TaskSpec(List.of(read(null)), List.of(), List.of(), List.of(OfferCause.NOT_READ), fallback),
                    "couldn't be read has no parts");
            bad(new TaskSpec(List.of(), List.of(), List.of(), List.of(), fallback), "couldn't be read has no parts");
            bad(new TaskSpec(List.of(), List.of(), List.of(), List.of(), model()), "at least one part");
            bad(new TaskSpec(List.of(read(null)), List.of(), List.of(), List.of(OfferCause.NOT_READ), model()),
                    "at least one part");
            store.create(newTask("t64-fallback", ALL_WORDS, TaskFixtures.fallback("unsure")), NOW);
        }

        @Test
        @DisplayName("a request stored in an earlier format can't be used: the step has no request (not an edited one), "
                + "and screens skip it")
        void earlierFormat() {
            TaskRef ref = store.create(newTask("turn-1"), NOW);
            IntentTaskEntity row = rows.get(ref.id());
            String old = row.getTaskJson().replace("\"v\":" + TaskStore.FORMAT_VERSION + ",",
                    "\"v\":" + (TaskStore.FORMAT_VERSION - 1) + ",");
            row.setTaskJson(old);
            row.setTaskS256(CanonicalJson.s256(old));
            sealAsTheGateway(row);
            TaskRef oldRef = new TaskRef(ref.id(), row.getTaskS256());
            assertThat(check(oldRef).result()).isEqualTo(TaskCheck.Result.NONE);
            assertThat(store.findForTurn("tenant-a", "sub-1", "agent-console", "turn-1", WORDS)).isPresent();
            // Bytes that aren't a task at all are still an edit.
            String broken = "{\"v\":" + TaskStore.FORMAT_VERSION + ",\"nope\":true}";
            row.setTaskJson(broken);
            row.setTaskS256(CanonicalJson.s256(broken));
            sealAsTheGateway(row);
            assertThat(check(new TaskRef(ref.id(), row.getTaskS256())).result()).isEqualTo(TaskCheck.Result.EDITED);
            assertThat(TaskStore.formatOf("not json")).isNull();
            assertThat(TaskStore.formatOf("{\"v\":\"2\"}")).isNull();
            assertThat(TaskStore.formatOf(old)).isEqualTo(TaskStore.FORMAT_VERSION - 1);
        }

        @Test
        @DisplayName("startup: no start without the one-request-per-turn key; earlier-format requests are counted, "
                + "never changed")
        void startup() {
            when(repository.countTurnKey()).thenReturn(0L);
            assertThatThrownBy(store::checkStoredFormat).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("uk_intent_task_turn").hasMessageContaining("Recreate the intent_task table");
            when(repository.countTurnKey()).thenReturn(1L);
            when(repository.countNotMarked(anyString())).thenReturn(3L);
            store.checkStoredFormat();
            verify(repository).countNotMarked("%\"v\":" + TaskStore.FORMAT_VERSION + ",\"wordsS256\":\"%");
            org.mockito.Mockito.verify(repository, org.mockito.Mockito.never()).deleteAll();
            org.mockito.Mockito.verify(repository, org.mockito.Mockito.never()).deleteById(any());
        }

        @Test
        @DisplayName("the format's mark is in every request of this format, and no value can put it in another's")
        void mark() {
            TaskRef ref = store.create(newTask("t64-mark", ALL_WORDS, full()), NOW);
            assertThat(rows.get(ref.id()).getTaskJson()).containsOnlyOnce(TaskStore.FORMAT_MARK);
            String json = new String(CanonicalJson.bytes(new TaskSpec(List.of(new Clause(null, Clause.Effect.READ,
                    Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(new TaskTarget(TaskStore.FORMAT_MARK, 0, 1,
                    TaskTarget.Provenance.LITERAL)), null, null, null, null, List.of(), List.of(), null, null)),
                    List.of(), List.of(), List.of(), model())), java.nio.charset.StandardCharsets.UTF_8);
            assertThat(json).doesNotContain(TaskStore.FORMAT_MARK);
        }
    }

    @Nested
    @DisplayName("step 65: the seal")
    class Seal65 {

        private static final String IDP = "https://idp.example/realms/r";
        private static final String DOOR = "6f1c2c0e-4b8e-4a8f-9a57-2f3a9c1d0b11";

        private NewTask sealed(String turn, TaskEnvelope.Source source, String door, String conversation,
                               String form) {
            return new NewTask("tenant-a", "sub-1", IDP, "agent-console", "person@example.com", "person", turn,
                    WORDS, readSpec(), "trace-1", false, null, null, source, door, conversation, form);
        }

        private NewTask sealed(String turn, String door, String conversation, String form) {
            return sealed(turn, TaskEnvelope.Source.PERSON, door, conversation, form);
        }

        @Test
        @DisplayName("a request is sealed with who made it, its door, its conversation, its form and its key, inside "
                + "the bytes its fingerprint covers, and reads back exactly")
        void roundTrip() {
            String form = CanonicalJson.s256("the form");
            TaskRef ref = store.create(sealed("t65-1", DOOR, "conversation-1", form), NOW);
            TaskCheck c = check(ref);
            assertThat(c.result()).isEqualTo(TaskCheck.Result.VALID);
            String key = rows.get(ref.id()).getKeyId();
            assertThat(key).isEqualTo(crypto.activeKeyId("tenant-a"));
            assertThat(c.task().envelope().seal()).isEqualTo(new TaskEnvelope.Seal(TaskEnvelope.Source.PERSON, DOOR,
                    "conversation-1", null, form, key));
            assertThat(rows.get(ref.id()).getTaskJson()).contains("\"seal\":{\"conversation\":\"conversation-1\","
                    + "\"door\":\"" + DOOR + "\",\"form\":\"" + form + "\",\"key\":\"" + key
                    + "\",\"source\":\"PERSON\"}");
            assertThat(CanonicalJson.s256(rows.get(ref.id()).getTaskJson())).isEqualTo(ref.s256());
            assertThat(store.findInTenant("tenant-a", ref.id())).isPresent();
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", "t65-1")).isPresent();
        }

        @Test
        @DisplayName("after key rotations the seal still verifies: the request keeps its key and its words read, and "
                + "a stop sealed with the new key verifies too")
        void afterRotation() {
            TaskRef ref = store.create(sealed("t65-2", DOOR, null, null), NOW);
            String key = rows.get(ref.id()).getKeyId();
            String rotated = crypto.keys().rotate("tenant-a", "admin", "test").newKeyId();

            TaskCheck c = check(ref);
            assertThat(c.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(c.task().envelope().seal().key()).isEqualTo(key).isNotEqualTo(rotated);
            assertThat(store.findWords(ref.id())).contains(WORDS);

            assertThat(store.stop(ref.id(), TaskStore.STOP_LOOP, NOW)).isTrue();
            assertThat(rows.get(ref.id()).getStatusKeyId()).isEqualTo(rotated);
            assertThat(check(ref).result()).as("stopped, not edited").isEqualTo(TaskCheck.Result.STOPPED);

            crypto.keys().rotate("tenant-a", "admin", "again");
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.STOPPED);
            assertThat(store.findWords(ref.id())).contains(WORDS);
            assertThat(store.keyIdOf(ref.id())).isEqualTo(key);
        }

        @Test
        @DisplayName("another of the tenant's keys put beside the request is refused as an edit, and screens skip it")
        void keySwapped() {
            TaskRef ref = store.create(sealed("t65-3", DOOR, null, null), NOW);
            String rotated = crypto.keys().rotate("tenant-a", "admin", "test").newKeyId();
            rows.get(ref.id()).setKeyId(rotated);
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.EDITED);
            assertThat(store.findInTenant("tenant-a", ref.id())).isEmpty();
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", "t65-3")).isEmpty();
        }

        @Test
        @DisplayName("a request of this format with its seal taken out, fingerprinted and status-sealed again as the "
                + "gateway would, is refused as an edit")
        void sealTakenOut() {
            TaskRef ref = store.create(sealed("t65-4", DOOR, null, null), NOW);
            IntentTaskEntity row = rows.get(ref.id());
            String noSeal = row.getTaskJson().replaceFirst("\"seal\":\\{[^}]*\\},", "");
            assertThat(noSeal).doesNotContain("\"seal\"").contains(TaskStore.FORMAT_MARK);
            row.setTaskJson(noSeal);
            row.setTaskS256(CanonicalJson.s256(noSeal));
            sealAsTheGateway(row);
            assertThat(check(new TaskRef(ref.id(), row.getTaskS256())).result()).isEqualTo(TaskCheck.Result.EDITED);
            assertThat(store.findInTenant("tenant-a", ref.id())).isEmpty();
        }

        @Test
        @DisplayName("a request with no person behind it is never stored; one read from the table anyway (a later "
                + "gateway's) is refused as no person, and shown as nobody's")
        void noPerson() {
            assertThatThrownBy(() -> store.create(sealed("t65-5", TaskEnvelope.Source.AUTOMATED_JOB, DOOR, null, null),
                    NOW)).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Only a person's request");
            assertThatThrownBy(() -> store.create(sealed("t65-5", null, DOOR, null, null), NOW))
                    .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Only a person's request");
            assertThat(rows).isEmpty();

            TaskRef ref = store.create(sealed("t65-6", DOOR, null, null), NOW);
            IntentTaskEntity row = rows.get(ref.id());
            String job = row.getTaskJson().replace("\"source\":\"PERSON\"", "\"source\":\"AUTOMATED_JOB\"");
            row.setTaskJson(job);
            row.setTaskS256(CanonicalJson.s256(job));
            sealAsTheGateway(row);
            TaskCheck c = check(new TaskRef(ref.id(), row.getTaskS256()));
            assertThat(c.result()).isEqualTo(TaskCheck.Result.NO_PERSON);
            assertThat(c.task()).as("never shown as the caller's").isNull();
            assertThat(store.findInTenant("tenant-a", ref.id())).isEmpty();
            assertThat(store.findOwnTurn("tenant-a", "sub-1", IDP, "agent-console", "t65-6")).isEmpty();
        }

        @Test
        @DisplayName("what the front door gives is checked: a door id written as an id, a short plain conversation id, "
                + "a fingerprint written as one")
        void shapes() {
            String form = CanonicalJson.s256("f");
            for (String door : List.of("", "not-an-id", DOOR.toUpperCase(java.util.Locale.ROOT), DOOR + " ")) {
                assertThatThrownBy(() -> store.create(sealed("t65-7", door, null, null), NOW))
                        .as(door).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("door id");
            }
            for (String conversation : List.of("", "a b", "x".repeat(129), "caf\u00e9")) {
                assertThatThrownBy(() -> store.create(sealed("t65-7", DOOR, conversation, null), NOW))
                        .as(conversation).isInstanceOf(IllegalArgumentException.class)
                        .hasMessageContaining("conversation id");
            }
            for (String bad : List.of("abc", form + "=", form + "0", form.substring(1) + "+", "")) {
                assertThatThrownBy(() -> store.create(sealed("t65-7", DOOR, null, bad), NOW))
                        .as(bad).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("fingerprint");
            }
            assertThat(rows).isEmpty();
            TaskRef ref = store.create(sealed("t65-8", DOOR, "x".repeat(128), form), NOW);
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.VALID);
        }
    }

    @Nested
    @DisplayName("build order step 72: a newer message ends the old request")
    class NewerMessage72 {

        private static final String IDP = "https://idp.example/realms/r";
        private static final String CHAT = "chat-1";

        private NewTask inChat(String turn, String conversation, Long sentAt) {
            return new NewTask("tenant-a", "sub-1", IDP, "agent-console", "person@example.com", "person", turn,
                    WORDS, readSpec(), "trace-1", false, null, null, TaskEnvelope.Source.PERSON, null, conversation,
                    sentAt, null);
        }

        private TaskStore.Created made(String turn, String conversation, Long sentAt, Instant at) {
            return store.createTask(inChat(turn, conversation, sentAt), at);
        }

        private TaskCheck use(TaskRef ref, TaskStore.Use use, Instant at) {
            return store.check(ref.id(), ref.s256(), "sub-1", IDP, "tenant-a", at, use, null);
        }

        @Test
        @DisplayName("the conversation and the message's time are sealed inside the request; with no conversation "
                + "no time is kept, and the stored bytes are as before")
        void sealed() {
            TaskStore.Created c = made("t72-1", CHAT, 1_766_300_000_123L, NOW);
            assertThat(c.envelope().seal().conversation()).isEqualTo(CHAT);
            assertThat(c.envelope().seal().sentAt()).isEqualTo(1_766_300_000_123L);
            IntentTaskEntity row = rows.get(c.ref().id());
            assertThat(row.getConversationId()).isEqualTo(CHAT);
            assertThat(row.getTaskJson()).contains("\"sentAt\":1766300000123");
            assertThat(check(c.ref()).task().envelope().seal().sentAt()).isEqualTo(1_766_300_000_123L);

            TaskStore.Created none = made("t72-2", null, 1_766_300_000_999L, NOW);
            assertThat(none.envelope().seal().sentAt()).as("no conversation: no time").isNull();
            assertThat(rows.get(none.ref().id()).getTaskJson()).doesNotContain("sentAt");
            assertThat(rows.get(none.ref().id()).getConversationId()).isNull();
            assertThat(check(none.ref()).result()).isEqualTo(TaskCheck.Result.VALID);
        }

        @Test
        @DisplayName("a request stored before step 72 (no message time in its seal) still reads, with none")
        void olderRowsRead() {
            TaskStore.Created c = made("t72-3", CHAT, null, NOW);
            assertThat(rows.get(c.ref().id()).getTaskJson()).doesNotContain("sentAt");
            TaskCheck t = check(c.ref());
            assertThat(t.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(t.task().envelope().seal().conversation()).isEqualTo(CHAT);
            assertThat(t.task().envelope().seal().sentAt()).isNull();
        }

        @Test
        @DisplayName("a message time that isn't after 1970 is refused")
        void badTime() {
            assertThatThrownBy(() -> made("t72-4", CHAT, 0L, NOW)).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> made("t72-5", CHAT, -5L, NOW)).isInstanceOf(IllegalArgumentException.class);
        }

        @Test
        @DisplayName("ended, its status is sealed and kept: every use but an approved exact action reads SUPERSEDED, "
                + "and it stays so for a fresh gateway reading the same store")
        void supersede() {
            TaskRef ref = made("t72-6", CHAT, 1L, NOW).ref();
            assertThat(store.supersede(ref.id(), NOW.plusSeconds(5))).isTrue();
            IntentTaskEntity row = rows.get(ref.id());
            assertThat(row.getStatus()).isEqualTo("SUPERSEDED");
            assertThat(row.getStatusReason()).isEqualTo(TaskStore.END_NEWER_MESSAGE);
            assertThat(TaskStatusSeal.matches(crypto, row)).isTrue();
            assertThat(store.supersede(ref.id(), NOW.plusSeconds(6))).as("only once").isFalse();

            assertThat(use(ref, TaskStore.Use.STEP, NOW).result()).isEqualTo(TaskCheck.Result.SUPERSEDED);
            assertThat(use(ref, TaskStore.Use.APPROVED_RUN, NOW).result()).isEqualTo(TaskCheck.Result.SUPERSEDED);
            assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.SUPERSEDED);
            TaskCheck exact = use(ref, TaskStore.Use.APPROVED_EXACT_ACTION, NOW);
            assertThat(exact.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(exact.task().superseded()).isTrue();
            // The approved card's own expiry bounds that run; the request's time doesn't.
            assertThat(use(ref, TaskStore.Use.APPROVED_EXACT_ACTION, NOW.plusSeconds(86_400)).result())
                    .isEqualTo(TaskCheck.Result.VALID);

            // A restart: another gateway, nothing in memory, the same store.
            IntentProperties props = new IntentProperties();
            TaskStore fresh = new TaskStore(repository, crypto, props, new TaskStateRegistry(props));
            assertThat(fresh.check(ref.id(), ref.s256(), "sub-1", IDP, "tenant-a", NOW, false).result())
                    .isEqualTo(TaskCheck.Result.SUPERSEDED);
            assertThat(fresh.findInTenant("tenant-a", ref.id()).orElseThrow().superseded()).isTrue();
        }

        @Test
        @DisplayName("build order step 89: a step an approved run caused may use its request until that run ends, "
                + "past the request's own lifetime and after a newer message ended it, never after; stopped is stopped")
        void replayedStep() {
            TaskRef write = store.create(newTask("t89-1", "buy 10 aaa", writeSpec()), NOW); // five minutes
            Instant until = NOW.plusSeconds(540).plusSeconds(120); // approved at minute 9: two minutes from then
            Instant minuteTen = NOW.plusSeconds(600);
            assertThat(store.check(write.id(), write.s256(), "sub-1", IDP, "tenant-a", minuteTen, TaskStore.Use.STEP,
                    null).result()).as("any other step of the request").isEqualTo(TaskCheck.Result.EXPIRED);
            assertThat(store.check(write.id(), write.s256(), "sub-1", IDP, "tenant-a", minuteTen,
                    TaskStore.Use.REPLAYED_STEP, until).result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(store.check(write.id(), write.s256(), "sub-1", IDP, "tenant-a", until,
                    TaskStore.Use.REPLAYED_STEP, until).result()).as("the run is over").isEqualTo(
                    TaskCheck.Result.EXPIRED);
            assertThat(store.check(write.id(), write.s256(), "sub-1", IDP, "tenant-a", NOW,
                    TaskStore.Use.REPLAYED_STEP, null).result()).as("no run to be timed by")
                    .isEqualTo(TaskCheck.Result.EXPIRED);
            // inside the request's own lifetime, the run's end still decides
            assertThat(store.check(write.id(), write.s256(), "sub-1", IDP, "tenant-a", NOW.plusSeconds(60),
                    TaskStore.Use.REPLAYED_STEP, NOW.plusSeconds(30)).result()).isEqualTo(TaskCheck.Result.EXPIRED);
            assertThat(TaskStore.Use.REPLAYED_STEP.approved()).as("its own lifetime is checked").isFalse();

            TaskRef ended = made("t89-2", CHAT, 1L, NOW).ref();
            assertThat(store.supersede(ended.id(), NOW.plusSeconds(5))).isTrue();
            assertThat(store.check(ended.id(), ended.s256(), "sub-1", IDP, "tenant-a", NOW.plusSeconds(10),
                    TaskStore.Use.REPLAYED_STEP, NOW.plusSeconds(100)).result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(store.check(ended.id(), ended.s256(), "sub-1", IDP, "tenant-a", NOW.plusSeconds(100),
                    TaskStore.Use.REPLAYED_STEP, NOW.plusSeconds(100)).result()).isEqualTo(TaskCheck.Result.EXPIRED);

            TaskRef stopped = made("t89-3", CHAT, 1L, NOW).ref();
            assertThat(store.stop(stopped.id(), TaskStore.STOP_PERSON, NOW)).isTrue();
            assertThat(store.check(stopped.id(), stopped.s256(), "sub-1", IDP, "tenant-a", NOW.plusSeconds(10),
                    TaskStore.Use.REPLAYED_STEP, NOW.plusSeconds(100)).result()).isEqualTo(TaskCheck.Result.STOPPED);
            assertThat(store.check(write.id(), write.s256(), "sub-2", IDP, "tenant-a", minuteTen,
                    TaskStore.Use.REPLAYED_STEP, until).result()).as("someone else's request")
                    .isEqualTo(TaskCheck.Result.WRONG_OWNER);
        }

        @Test
        @DisplayName("only an active request ends: a stopped one stays stopped, and a status set outside the gateway "
                + "reads as edited")
        void onlyActive() {
            TaskRef stopped = made("t72-7", CHAT, 1L, NOW).ref();
            assertThat(store.stop(stopped.id(), TaskStore.STOP_PERSON, NOW)).isTrue();
            assertThat(store.supersede(stopped.id(), NOW)).isFalse();
            assertThat(rows.get(stopped.id()).getStatus()).isEqualTo("STOPPED");
            verify(repository, never()).markSuperseded(eq(stopped.id()), any(), any(), any(), any());

            TaskRef planted = made("t72-8", CHAT, 1L, NOW).ref();
            rows.get(planted.id()).setStatus("SUPERSEDED"); // set in the database, not by the gateway
            assertThat(check(planted).result()).isEqualTo(TaskCheck.Result.EDITED);
            assertThat(use(planted, TaskStore.Use.APPROVED_EXACT_ACTION, NOW).result())
                    .isEqualTo(TaskCheck.Result.EDITED);
        }

        @Test
        @DisplayName("a conversation's other requests: the same person at the same door in the same conversation, "
                + "each checked against its sealed bytes")
        void others() {
            TaskStore.Created first = made("t72-10", CHAT, 1_000L, NOW);
            TaskStore.Created second = made("t72-11", CHAT, 2_000L, NOW.plusSeconds(10));
            made("t72-12", "chat-2", 3_000L, NOW.plusSeconds(20)); // another conversation
            store.createTask(new NewTask("tenant-a", "sub-2", IDP, "agent-console", "x@example.com", "x", "t72-13",
                    WORDS, readSpec(), "trace-1", false, null, null, TaskEnvelope.Source.PERSON, null, CHAT, 4_000L,
                    null), NOW.plusSeconds(30)); // another person
            store.createTask(new NewTask("tenant-a", "sub-1", IDP, "support-portal", "person@example.com", "person",
                    "t72-14", WORDS, readSpec(), "trace-1", false, null, null, TaskEnvelope.Source.PERSON, null, CHAT,
                    5_000L, null), NOW.plusSeconds(40)); // another door
            TaskStore.Created newest = made("t72-15", CHAT, 6_000L, NOW.plusSeconds(50));

            List<UUID> ids = store.othersInConversation(newest.ref().id(), newest.envelope(), NOW.minusSeconds(60))
                    .stream().map(t -> t.id()).toList();
            assertThat(ids).containsExactly(second.ref().id(), first.ref().id());
            assertThat(store.othersInConversation(newest.ref().id(), newest.envelope(), NOW.plusSeconds(5)))
                    .as("made before the look-back: left out").hasSize(1);

            // A row moved into this conversation by changing its plain copy: its sealed bytes say otherwise.
            TaskStore.Created elsewhere = made("t72-16", "chat-9", 7_000L, NOW.plusSeconds(55));
            rows.get(elsewhere.ref().id()).setConversationId(CHAT);
            // A row moved to this person by changing its plain copy of the owner: its sealed owner is someone else.
            TaskStore.Created someone = store.createTask(new NewTask("tenant-a", "sub-2", IDP, "agent-console",
                    "x@example.com", "x", "t72-18", WORDS, readSpec(), "trace-1", false, null, null,
                    TaskEnvelope.Source.PERSON, null, CHAT, 8_000L, null), NOW.plusSeconds(56));
            rows.get(someone.ref().id()).setOwnerSub("sub-1");
            // The same account name at another sign-in provider is another person.
            store.createTask(new NewTask("tenant-a", "sub-1", "https://other.example/realms/r", "agent-console",
                    "y@example.com", "y", "t72-19", WORDS, readSpec(), "trace-1", false, null, null,
                    TaskEnvelope.Source.PERSON, null, CHAT, 9_000L, null), NOW.plusSeconds(57));
            // A row whose status was changed outside the gateway.
            rows.get(first.ref().id()).setStatusReason("planted");
            ids = store.othersInConversation(newest.ref().id(), newest.envelope(), NOW.minusSeconds(60))
                    .stream().map(t -> t.id()).toList();
            assertThat(ids).containsExactly(second.ref().id());

            assertThat(store.othersInConversation(newest.ref().id(), made("t72-17", null, null, NOW).envelope(),
                    NOW.minusSeconds(60))).as("no conversation: none").isEmpty();
        }

        @Test
        @DisplayName("step 73: a person's live requests in a conversation at a door: active, within their time and "
                + "made since the look-back, each checked against its seal; none when a part is missing")
        void live() {
            TaskStore.Created a = made("t73-1", CHAT, 1_000L, NOW);
            TaskStore.Created b = made("t73-2", CHAT, 2_000L, NOW.plusSeconds(10));
            assertThat(store.stop(b.ref().id(), TaskStore.STOP_PERSON, NOW.plusSeconds(11))).isTrue();
            TaskStore.Created c = made("t73-3", CHAT, 3_000L, NOW.plusSeconds(20));
            assertThat(store.supersede(c.ref().id(), NOW.plusSeconds(21))).isTrue();
            made("t73-4", "chat-2", 4_000L, NOW.plusSeconds(30)); // another conversation
            TaskStore.Created e = made("t73-5", CHAT, 5_000L, NOW.plusSeconds(40));

            assertThat(store.liveInConversation("tenant-a", "sub-1", IDP, "agent-console", CHAT, NOW.minusSeconds(60),
                    NOW.plusSeconds(50))).extracting(t -> t.id()).containsExactly(e.ref().id(), a.ref().id());
            assertThat(store.liveInConversation("tenant-a", "sub-1", IDP, "agent-console", CHAT, NOW.plusSeconds(5),
                    NOW.plusSeconds(50))).as("made before the look-back: left out").extracting(t -> t.id())
                    .containsExactly(e.ref().id());
            Instant aEnds = Instant.ofEpochSecond(a.envelope().exp());
            assertThat(store.liveInConversation("tenant-a", "sub-1", IDP, "agent-console", CHAT, NOW.minusSeconds(60),
                    aEnds)).as("past its time").extracting(t -> t.id()).doesNotContain(a.ref().id());
            assertThat(store.liveInConversation("tenant-a", "sub-1", "https://other.example/realms/r",
                    "agent-console", CHAT, NOW.minusSeconds(60), NOW.plusSeconds(50)))
                    .as("the same account at another sign-in provider is another person").isEmpty();
            assertThat(store.liveInConversation("tenant-a", "sub-1", IDP, "support-portal", CHAT, NOW.minusSeconds(60),
                    NOW.plusSeconds(50))).as("another door").isEmpty();

            rows.get(a.ref().id()).setStatusReason("planted"); // its status changed outside the gateway
            assertThat(store.liveInConversation("tenant-a", "sub-1", IDP, "agent-console", CHAT, NOW.minusSeconds(60),
                    NOW.plusSeconds(50))).extracting(t -> t.id()).containsExactly(e.ref().id());

            assertThat(store.liveInConversation(null, "sub-1", IDP, "agent-console", CHAT, NOW, NOW)).isEmpty();
            assertThat(store.liveInConversation("tenant-a", "sub-1", null, "agent-console", CHAT, NOW, NOW)).isEmpty();
            assertThat(store.liveInConversation("tenant-a", "sub-1", IDP, "agent-console", null, NOW, NOW)).isEmpty();
            assertThat(store.liveInConversation("tenant-a", "sub-1", IDP, "agent-console", CHAT, null, NOW)).isEmpty();
        }

        @Test
        @DisplayName("which came first: by the message's time when both say, else by when each was made; the same "
                + "moment is neither")
        void earlier() {
            TaskEnvelope a = made("t72-20", CHAT, 1_000L, NOW.plusSeconds(30)).envelope();
            TaskEnvelope b = made("t72-21", CHAT, 2_000L, NOW).envelope();
            assertThat(TaskStore.earlier(a, b)).as("sent first, made later: still the older").isTrue();
            assertThat(TaskStore.earlier(b, a)).isFalse();
            TaskEnvelope c = made("t72-22", CHAT, null, NOW.plusSeconds(60)).envelope();
            assertThat(TaskStore.earlier(b, c)).as("one without a time: by when made").isTrue();
            assertThat(TaskStore.earlier(c, b)).isFalse();
            TaskEnvelope d = made("t72-23", CHAT, 2_000L, NOW.plusSeconds(90)).envelope();
            assertThat(TaskStore.earlier(b, d)).isFalse();
            assertThat(TaskStore.earlier(d, b)).isFalse();
            assertThat(TaskStore.earlier(null, b)).isFalse();
        }
    }

    @Nested
    @DisplayName("build order step 75: earlier messages, cut messages and suggestions")
    class Earlier75 {

        private static final String IDP = "https://idp.example/realms/r";
        private static final String CHAT = "chat-75";

        private TaskStore.Created made(String turn, String sub, String azp, String conversation, Long sentAt,
                                       TaskSpec spec, Instant at) {
            return store.createTask(new NewTask("tenant-a", sub, IDP, azp, "person@example.com", "person", turn,
                    WORDS, spec, "trace-1", false, null, null, TaskEnvelope.Source.PERSON, null, conversation, sentAt,
                    null), at);
        }

        private TaskStore.Created made(String turn, Long sentAt, Instant at) {
            return made(turn, "sub-1", "agent-console", CHAT, sentAt, readSpec(), at);
        }

        @Test
        @DisplayName("the person's requests from earlier messages in the chat at the door: newest first, sent before "
                + "the new message (or made before it when either has no time), never the new turn's own, each "
                + "checked against its seal; none when a part is missing")
        void earlierInConversation() {
            TaskStore.Created a = made("t75-1", 1_000L, NOW);
            TaskStore.Created b = made("t75-2", 2_000L, NOW.plusSeconds(10));
            TaskStore.Created later = made("t75-3", 9_000L, NOW.plusSeconds(20)); // sent after the new message
            made("t75-4", "sub-1", "agent-console", "chat-other", 3_000L, readSpec(), NOW.plusSeconds(30));
            made("t75-5", "sub-2", "agent-console", CHAT, 3_000L, readSpec(), NOW.plusSeconds(30));
            made("t75-6", "sub-1", "support-portal", CHAT, 3_000L, readSpec(), NOW.plusSeconds(30));
            TaskStore.Created own = made("t75-7", 4_000L, NOW.plusSeconds(40)); // the new turn's own request

            assertThat(store.earlierInConversation("tenant-a", "sub-1", IDP, "agent-console", CHAT, 5_000L, "t75-7",
                    NOW.minusSeconds(60), NOW.plusSeconds(50))).extracting(t -> t.id())
                    .containsExactly(b.ref().id(), a.ref().id());
            assertThat(store.earlierInConversation("tenant-a", "sub-1", IDP, "agent-console", CHAT, 5_000L, null,
                    NOW.minusSeconds(60), NOW.plusSeconds(50))).extracting(t -> t.id())
                    .as("another turn's request sent before is an earlier message")
                    .containsExactly(own.ref().id(), b.ref().id(), a.ref().id());
            assertThat(store.earlierInConversation("tenant-a", "sub-1", IDP, "agent-console", CHAT, null, "t75-9",
                    NOW.minusSeconds(60), NOW.plusSeconds(25))).extracting(t -> t.id())
                    .as("no time on the new message: made before it").containsExactly(later.ref().id(), b.ref().id(),
                            a.ref().id());
            assertThat(store.earlierInConversation("tenant-a", "sub-1", IDP, "agent-console", CHAT, 5_000L, "t75-7",
                    NOW.plusSeconds(5), NOW.plusSeconds(50))).as("made before the look-back: left out")
                    .extracting(t -> t.id()).containsExactly(b.ref().id());

            rows.get(b.ref().id()).setStatusReason("planted"); // its status changed outside the gateway
            assertThat(store.earlierInConversation("tenant-a", "sub-1", IDP, "agent-console", CHAT, 5_000L, "t75-7",
                    NOW.minusSeconds(60), NOW.plusSeconds(50))).extracting(t -> t.id()).containsExactly(a.ref().id());

            assertThat(store.earlierInConversation("tenant-a", "sub-1", IDP, "agent-console", null, 5_000L, "t75-7",
                    NOW.minusSeconds(60), NOW)).isEmpty();
            assertThat(store.earlierInConversation(null, "sub-1", IDP, "agent-console", CHAT, 5_000L, "t75-7",
                    NOW.minusSeconds(60), NOW)).isEmpty();
            assertThat(store.earlierInConversation("tenant-a", "sub-1", IDP, "agent-console", CHAT, 5_000L, "t75-7",
                    null, NOW)).isEmpty();
        }

        @Test
        @DisplayName("earlier values, a cut message and a suggestion are sealed with the request and read back; a "
                + "request with none of them is stored exactly as before")
        void sealedAndReadBack() {
            UUID from = UUID.randomUUID();
            TaskSpec spec = readSpec().withEarlier(List.of(new EarlierValue("MSFT", from.toString(), 1_766_300_000L)));
            TypedWords cut = new TypedWords(TypedWords.Marks.MARKED, 3, 1, 1, 5000, null);
            TaskSpec cutSpec = new TaskSpec(spec.clauses(), spec.excluded(), spec.ceilings(), spec.offer(),
                    spec.capture().withTyped(cut), spec.earlier());
            TaskStore.Created c = made("t75-20", "sub-1", "agent-console", CHAT, 1_000L, cutSpec, NOW);
            String json = rows.get(c.ref().id()).getTaskJson();
            assertThat(json).contains("\"earlier\":[{").contains("\"cutFrom\":5000").doesNotContain("suggestion");
            TaskCheck t = check(c.ref());
            assertThat(t.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(t.task().envelope().task().earlierValues())
                    .containsExactly(new EarlierValue("MSFT", from.toString(), 1_766_300_000L));
            assertThat(t.task().envelope().task().capture().typed().cutFrom()).isEqualTo(5000);

            TypedWords chip = new TypedWords(TypedWords.Marks.MARKED, 3, 0, 0, 0, "research-one");
            TaskSpec chipSpec = new TaskSpec(readSpec().clauses(), readSpec().excluded(), readSpec().ceilings(),
                    readSpec().offer(), readSpec().capture().withTyped(chip));
            TaskStore.Created s = made("t75-21", "sub-1", "agent-console", CHAT, 2_000L, chipSpec, NOW);
            assertThat(rows.get(s.ref().id()).getTaskJson()).contains("\"suggestion\":\"research-one\"")
                    .doesNotContain("cutFrom").doesNotContain("\"earlier\"");
            assertThat(check(s.ref()).task().envelope().task().capture().typed().suggestion())
                    .isEqualTo("research-one");

            String other = UUID.randomUUID().toString();
            assertThatThrownBy(() -> made("t75-23", "sub-1", "agent-console", CHAT, 1_000L, readSpec().withEarlier(
                    List.of(new EarlierValue("MSFT", "not-an-id", 1L))), NOW))
                    .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> made("t75-24", "sub-1", "agent-console", CHAT, 1_000L, readSpec().withEarlier(
                    List.of(new EarlierValue("MSFT", other, 1L), new EarlierValue("MSFT", other, 2L))), NOW))
                    .as("each once").isInstanceOf(IllegalArgumentException.class);
            List<EarlierValue> eleven = new java.util.ArrayList<>();
            for (int i = 0; i < 11; i++) {
                eleven.add(new EarlierValue("V" + i, other, 1L));
            }
            assertThatThrownBy(() -> made("t75-25", "sub-1", "agent-console", CHAT, 1_000L,
                    readSpec().withEarlier(eleven), NOW)).isInstanceOf(IllegalArgumentException.class);

            // Build order step 113: what the answers brought back, and who the sends went to, each kind in its limit.
            EarlierValue typed = new EarlierValue("ORD-1", other, 1L);
            List<EarlierValue> full = new java.util.ArrayList<>();
            for (int i = 0; i < 10; i++) {
                full.add(i == 0 ? typed : new EarlierValue("V" + i, other, 1L));
            }
            for (int i = 0; i < 10; i++) {
                full.add(new EarlierValue("PAY-" + i, other, 1L, null, "ORD-1"));
            }
            for (int i = 0; i < 5; i++) {
                full.add(new EarlierValue(i == 0 ? "ORD-1" : "p" + i + "@example.com", other, 1L,
                        EarlierValue.RECIPIENT, null)); // the same text may be both
            }
            TaskStore.Created most = made("t113-1", "sub-1", "agent-console", CHAT, 1_000L,
                    readSpec().withEarlier(full), NOW);
            TaskSpec kept = check(most.ref()).task().envelope().task();
            assertThat(kept.earlierValues()).isEqualTo(full);
            assertThat(kept.earlierTargets()).hasSize(20);
            assertThat(kept.earlierRecipients()).hasSize(5);
            for (EarlierValue tooMany : List.of(new EarlierValue("PAY-x", other, 1L, null, "ORD-1"),
                    new EarlierValue("x@example.com", other, 1L, EarlierValue.RECIPIENT, null),
                    new EarlierValue("V10", other, 1L))) {
                List<EarlierValue> over = new java.util.ArrayList<>(full);
                over.add(tooMany);
                assertThatThrownBy(() -> made("t113-2", "sub-1", "agent-console", CHAT, 1_000L,
                        readSpec().withEarlier(over), NOW)).isInstanceOf(IllegalArgumentException.class)
                        .hasMessageContaining("at most 10 values from earlier messages, 10 their answers brought back "
                                + "and 5 people their sends went to");
            }
            assertThatThrownBy(() -> made("t113-3", "sub-1", "agent-console", CHAT, 1_000L, readSpec().withEarlier(
                    List.of(new EarlierValue("PAY-1", other, 1L, null, "ORD-1"))), NOW))
                    .as("through a value the request doesn't have").isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("came through one the person typed");
            assertThatThrownBy(() -> made("t113-4", "sub-1", "agent-console", CHAT, 1_000L, readSpec().withEarlier(
                    List.of(typed, new EarlierValue("PAY-1", other, 1L, null, "ORD-1"),
                            new EarlierValue("SUB-1", other, 1L, null, "PAY-1"))), NOW))
                    .as("through another that came back").isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> made("t113-5", "sub-1", "agent-console", CHAT, 1_000L, readSpec().withEarlier(
                    List.of(new EarlierValue("x".repeat(TaskStore.MAX_EARLIER_VALUE + 1), other, 1L))), NOW))
                    .isInstanceOf(IllegalArgumentException.class);

            TaskStore.Created plain = made("t75-22", 3_000L, NOW);
            assertThat(rows.get(plain.ref().id()).getTaskJson()).doesNotContain("earlier").doesNotContain("cutFrom")
                    .doesNotContain("suggestion");
            assertThat(check(plain.ref()).task().envelope().task().earlierValues()).isEmpty();
        }
    }

    @Nested
    @DisplayName("build order step 78: the names a request couldn't match")
    class Unmatched78 {

        private static final String SAID = "news on Cerebras and Groq";

        private TaskSpec withNames(List<TaskSlot> names) {
            return TaskFixtures.spec(TaskMode.READ, true, List.of(), null, null, false, null, model())
                    .withUnmatched(names);
        }

        @Test
        @DisplayName("kept with the request, each where the person typed it, and left out of the bytes when there are "
                + "none")
        void kept() {
            List<TaskSlot> names = List.of(new TaskSlot("Cerebras", 8, 16), new TaskSlot("Groq", 21, 25));
            TaskRef ref = store.create(newTask("t78-1", SAID, withNames(names)), NOW);
            TaskCheck c = check(ref);
            assertThat(c.result()).isEqualTo(TaskCheck.Result.VALID);
            assertThat(c.task().envelope().task().unmatchedNames()).isEqualTo(names);
            assertThat(rows.get(ref.id()).getTaskJson()).contains("\"unmatched\":[");
            TaskRef none = store.create(newTask("t78-2", SAID, withNames(List.of())), NOW);
            assertThat(rows.get(none.id()).getTaskJson()).doesNotContain("unmatched");
            assertThat(check(none).result()).as("a request stored with no such field reads as before")
                    .isEqualTo(TaskCheck.Result.VALID);
            assertThat(check(none).task().envelope().task().unmatchedNames()).isEmpty();
        }

        @Test
        @DisplayName("refused: a blank or over-long name, one that points outside the words, or too many")
        void refused() {
            for (List<TaskSlot> bad : List.of(List.of(new TaskSlot(" ", 8, 16)),
                    List.of(new TaskSlot("C".repeat(TaskStore.MAX_UNMATCHED_NAME + 1), 0, 25)),
                    List.of(new TaskSlot("Groq", 21, 26)), List.of(new TaskSlot("Groq", -1, 4)),
                    List.of(new TaskSlot("Groq", 21, 21)))) {
                assertThatThrownBy(() -> store.create(newTask("t78-3", SAID, withNames(bad)), NOW))
                        .isInstanceOf(IllegalArgumentException.class);
            }
            List<TaskSlot> many = new java.util.ArrayList<>();
            for (int i = 0; i <= TaskStore.MOST_VALUES; i++) {
                many.add(new TaskSlot("Groq", 21, 25));
            }
            assertThatThrownBy(() -> store.create(newTask("t78-4", SAID, withNames(many)), NOW))
                    .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("names it couldn't match");
        }
    }
}
