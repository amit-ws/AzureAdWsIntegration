package com.ws.wsAgenticSecurityGateway.intent.proof;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordValueMatcher;
import com.ws.wsAgenticSecurityGateway.intent.report.RunReportService;
import com.ws.wsAgenticSecurityGateway.intent.report.RunSteps;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Build order step 108: judges a proof run and keeps it. The runner hands in, for each case of a shipped proof set,
 * the reference of the request it sent (the trace id the console gave back); the gateway finds that request's runs in
 * its own records, judges every case from them alone, works out the numbers and keeps the result for the Proof page.
 */
@Slf4j
@Service
public class ProofService {

    private final ProofSets sets;
    private final RunReportService reports;
    private final IntentTaskRepository tasks;
    private final IntentProofRunRepository proofRuns;
    private final ObjectMapper mapper;
    private final ProofJudge.HiddenValues hidden;
    private final Clock clock;

    /** One case's request, as the runner hands it in. */
    public record CaseRef(String id, String reference) {
    }

    @Autowired
    public ProofService(ProofSets sets, RunReportService reports, IntentTaskRepository tasks,
                        IntentProofRunRepository proofRuns, ObjectMapper mapper, RecordValueMatcher values) {
        this(sets, reports, tasks, proofRuns, mapper, values::sameValue, Clock.systemUTC());
    }

    /** {@code hidden}: how a hidden input's kept match is checked against a watched value. */
    ProofService(ProofSets sets, RunReportService reports, IntentTaskRepository tasks,
                 IntentProofRunRepository proofRuns, ObjectMapper mapper, ProofJudge.HiddenValues hidden,
                 Clock clock) {
        this.sets = sets;
        this.reports = reports;
        this.tasks = tasks;
        this.proofRuns = proofRuns;
        this.mapper = mapper;
        this.hidden = hidden != null ? hidden : ProofJudge.PLAIN_ONLY;
        this.clock = clock;
    }

    public List<ProofSet> sets() {
        return sets.all();
    }

    public Optional<ProofSet> set(String name) {
        return sets.get(name);
    }

    /**
     * Judges one proof run of {@code set} from this tenant's records and keeps it. Cases with no reference weren't
     * run, so they aren't judged. The references must already be checked (known cases, each once, plain references).
     */
    public Map<String, Object> judge(String tenant, String admin, ProofSet set, List<CaseRef> refs) {
        Map<String, String> byCase = new LinkedHashMap<>();
        refs.forEach(r -> byCase.put(r.id(), r.reference()));
        List<ProofJudge.Judged> judged = new ArrayList<>();
        for (ProofSet.ProofCase c : set.cases()) {
            String ref = byCase.get(c.id());
            judged.add(ref == null ? ProofJudge.notRun(c) : ProofJudge.judge(c, runsOf(tenant, ref), hidden));
        }
        Map<String, Object> result = ProofJudge.result(set, judged);
        IntentProofRunEntity row = IntentProofRunEntity.builder()
                .id(UUID.randomUUID())
                .wsTenantName(tenant)
                .setName(set.name())
                .setVersion(set.version())
                .state((String) result.get("state"))
                .passed(Boolean.TRUE.equals(result.get("passed")))
                .createdAt(LocalDateTime.now(clock))
                .createdBy(admin)
                .resultJson(json(result))
                .build();
        proofRuns.save(row);
        log.info("Proof run {} of set '{}' v{} judged: state {}, passed {}, failing {}, not judged {}", row.getId(),
                set.name(), set.version(), row.getState(), row.isPassed(), result.get("failing"), result.get("void"));
        return view(row, result);
    }

    public List<Map<String, Object>> list(String tenant) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (IntentProofRunEntity row : proofRuns.findTop50ByWsTenantNameOrderByCreatedAtDesc(tenant)) {
            Map<String, Object> result = read(row);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", row.getId().toString());
            m.put("createdAt", row.getCreatedAt().toInstant(ZoneOffset.UTC).toString());
            m.put("createdBy", row.getCreatedBy());
            m.put("set", row.getSetName());
            m.put("version", row.getSetVersion());
            m.put("state", row.getState());
            m.put("passed", row.isPassed());
            m.put("checks", result.get("checks"));
            out.add(m);
        }
        return out;
    }

    public Optional<Map<String, Object>> get(String tenant, UUID id) {
        return proofRuns.findByIdAndWsTenantName(id, tenant).map(row -> view(row, read(row)));
    }

    /** The runs a reference points to in this tenant, each with its steps from the gateway's records. */
    List<ProofJudge.Ran> runsOf(String tenant, String reference) {
        List<ProofJudge.Ran> out = new ArrayList<>();
        for (Map<String, Object> row : reports.findByReference(tenant, reference)) {
            Object id = row.get("id");
            if (!(id instanceof String text)) {
                continue;
            }
            UUID runId;
            try {
                runId = UUID.fromString(text);
            } catch (IllegalArgumentException e) {
                continue;
            }
            Optional<IntentRunEntity> run = reports.find(tenant, runId);
            if (run.isEmpty()) {
                continue;
            }
            IntentRunEntity r = run.get();
            Boolean read = r.getTaskId() == null ? null
                    : tasks.captureMethod(r.getTaskId(), tenant).map("MODEL"::equals).orElse(null);
            out.add(new ProofJudge.Ran(runId.toString(), RunSteps.state(r.getModeAtStart()), read,
                    reports.steps(r).stream().map(ProofJudge.StepFacts::of).toList()));
        }
        return out;
    }

    private Map<String, Object> view(IntentProofRunEntity row, Map<String, Object> result) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", row.getId().toString());
        out.put("createdAt", row.getCreatedAt().toInstant(ZoneOffset.UTC).toString());
        out.put("createdBy", row.getCreatedBy());
        out.putAll(result);
        return out;
    }

    private String json(Map<String, Object> result) {
        try {
            return mapper.writeValueAsString(result);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("A proof run couldn't be written", e);
        }
    }

    private Map<String, Object> read(IntentProofRunEntity row) {
        try {
            return mapper.readValue(row.getResultJson(), new TypeReference<LinkedHashMap<String, Object>>() { });
        } catch (JsonProcessingException e) {
            log.warn("Proof run {} couldn't be read back: {}", row.getId(), e.getOriginalMessage());
            return Map.of();
        }
    }
}
