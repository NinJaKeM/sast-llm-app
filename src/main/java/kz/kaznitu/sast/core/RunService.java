package kz.kaznitu.sast.core;

import kz.kaznitu.sast.api.dto.ProjectSummary;
import kz.kaznitu.sast.api.dto.RunSummary;
import kz.kaznitu.sast.model.AnalysisReport;
import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.model.Severity;
import kz.kaznitu.sast.persistence.FindingEntity;
import kz.kaznitu.sast.persistence.RunStatus;
import kz.kaznitu.sast.persistence.ScanRun;
import kz.kaznitu.sast.persistence.ScanRunRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Управление жизненным циклом прогонов анализа и хранением их результатов в БД.
 */
@Service
public class RunService {

    private final ScanRunRepository repository;

    public RunService(ScanRunRepository repository) {
        this.repository = repository;
    }

    @Transactional
    public String createRun(String projectPath) {
        ScanRun run = new ScanRun();
        run.setId(UUID.randomUUID().toString());
        run.setProjectPath(projectPath);
        run.setStatus(RunStatus.QUEUED);
        run.setStartedAt(Instant.now());
        repository.save(run);
        return run.getId();
    }

    @Transactional
    public void markRunning(String runId) {
        repository.findById(runId).ifPresent(run -> {
            run.setStatus(RunStatus.RUNNING);
            repository.save(run);
        });
    }

    @Transactional
    public void complete(String runId, AnalysisReport report) {
        ScanRun run = repository.findById(runId).orElseThrow();
        markBaselineDiff(run, report);
        run.setStatus(RunStatus.DONE);
        run.setFinishedAt(Instant.now());
        run.setScannedFiles(report.getScannedFiles());
        run.setLlmProvider(report.getLlmProvider());
        run.setLlmModel(report.getLlmModel());
        run.setTotalFindings(report.getTotalFindings());
        run.getFindings().clear();
        for (Finding f : report.getFindings()) {
            run.addFinding(toEntity(f));
        }
        repository.save(run);
    }

    /**
     * Baseline/diff: помечает находки как новые или уже встречавшиеся в предыдущем
     * успешном прогоне того же проекта. Если предыдущего прогона нет — флаг остаётся null.
     */
    private void markBaselineDiff(ScanRun current, AnalysisReport report) {
        Optional<ScanRun> previous = repository.findFirstByProjectPathAndStatusAndIdNotOrderByStartedAtDesc(
                current.getProjectPath(), RunStatus.DONE, current.getId());
        if (previous.isEmpty()) {
            for (Finding f : report.getFindings()) {
                f.setNewFinding(null);
            }
            return;
        }
        java.util.Set<String> known = previous.get().getFindings().stream()
                .map(RunService::fingerprintEntity)
                .collect(Collectors.toSet());
        for (Finding f : report.getFindings()) {
            f.setNewFinding(!known.contains(fingerprint(f)));
        }
    }

    private static String fingerprint(Finding f) {
        return f.getRuleId() + "|" + f.getFile() + "|" + normalize(f.getSnippet());
    }

    private static String fingerprintEntity(FindingEntity e) {
        return e.getRuleId() + "|" + e.getFile() + "|" + normalize(e.getSnippet());
    }

    private static String normalize(String s) {
        return s == null ? "" : s.trim().replaceAll("\\s+", " ");
    }

    @Transactional
    public void fail(String runId, String message) {
        repository.findById(runId).ifPresent(run -> {
            run.setStatus(RunStatus.FAILED);
            run.setFinishedAt(Instant.now());
            run.setError(message != null && message.length() > 1900 ? message.substring(0, 1900) : message);
            repository.save(run);
        });
    }

    /**
     * SonarQube-style project list: the latest run of each analyzed project (path or URL)
     * with aggregated metrics, ratings and quality-gate status.
     */
    @Transactional(readOnly = true)
    public List<ProjectSummary> listProjects(double threshold) {
        List<ScanRun> runs = repository.findAllByOrderByStartedAtDesc();
        Map<String, ScanRun> latestByProject = new LinkedHashMap<>();
        for (ScanRun run : runs) {
            if (run.getProjectPath() != null) {
                latestByProject.putIfAbsent(run.getProjectPath(), run);
            }
        }
        List<ProjectSummary> result = new ArrayList<>();
        for (ScanRun run : latestByProject.values()) {
            result.add(toProjectSummary(run, threshold));
        }
        return result;
    }

    private ProjectSummary toProjectSummary(ScanRun run, double threshold) {
        List<Finding> findings = run.getFindings().stream().map(this::toFinding).toList();
        Map<String, Long> bySeverity = countBy(findings, f -> f.effectiveSeverity().name());
        Map<String, Long> byCategory = countBy(findings, f -> f.getCategory().name());
        int newFindings = (int) findings.stream()
                .filter(f -> Boolean.TRUE.equals(f.getNewFinding())).count();
        int vulnerabilities = (int) findings.stream()
                .filter(f -> f.getCategory() == Category.SECURITY).count();
        int codeSmells = (int) findings.stream()
                .filter(f -> f.getCategory() == Category.TECH_DEBT).count();
        int debtMinutes = findings.stream()
                .filter(f -> f.getCategory() == Category.TECH_DEBT)
                .mapToInt(f -> switch (f.effectiveSeverity()) {
                    case CRITICAL -> 60;
                    case HIGH -> 30;
                    case MEDIUM -> 15;
                    case LOW -> 5;
                    case INFO -> 0;
                }).sum();
        int blocking = (int) findings.stream()
                .filter(f -> !f.isFalsePositive() && f.getPriorityScore() >= threshold).count();
        String gateStatus = run.getStatus() != RunStatus.DONE ? "NOT_COMPUTED"
                : (blocking > 0 ? "FAILED" : "PASSED");
        String securityRating = rating(findings.stream()
                .filter(f -> f.getCategory() == Category.SECURITY)
                .map(Finding::effectiveSeverity).toList());
        String maintainabilityRating = rating(findings.stream()
                .filter(f -> f.getCategory() == Category.TECH_DEBT)
                .map(Finding::effectiveSeverity).toList());
        Instant when = run.getFinishedAt() != null ? run.getFinishedAt() : run.getStartedAt();
        return new ProjectSummary(
                projectKey(run.getProjectPath()), projectName(run.getProjectPath()), run.getProjectPath(),
                run.getId(), run.getStatus(), when, run.getScannedFiles(), run.getTotalFindings(),
                bySeverity, byCategory, newFindings, vulnerabilities, codeSmells, debtMinutes,
                securityRating, maintainabilityRating, gateStatus, blocking, threshold,
                run.getLlmProvider(), run.getLlmModel());
    }

    private static String projectKey(String projectPath) {
        return UUID.nameUUIDFromBytes(("sast-project:" + projectPath).getBytes(StandardCharsets.UTF_8)).toString();
    }

    private static String projectName(String projectPath) {
        if (projectPath == null || projectPath.isBlank()) {
            return "unknown";
        }
        String p = projectPath.trim();
        int gh = p.indexOf("github.com/");
        if (gh >= 0) {
            String after = p.substring(gh + "github.com/".length());
            String[] parts = after.split("/");
            if (parts.length >= 2) {
                String repo = parts[1].replaceAll("\\.git$", "");
                return parts[0] + "/" + repo;
            }
        }
        String normalized = p.replace('\\', '/');
        while (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        int slash = normalized.lastIndexOf('/');
        return slash >= 0 && slash < normalized.length() - 1
                ? normalized.substring(slash + 1) : normalized;
    }

    /** SonarQube-like A..E rating derived from the worst severity in the category. */
    private static String rating(List<Severity> severities) {
        if (severities.isEmpty()) {
            return "A";
        }
        Severity worst = severities.stream()
                .max(Comparator.comparingInt(Severity::weight)).orElse(Severity.INFO);
        return switch (worst) {
            case CRITICAL -> "E";
            case HIGH -> "D";
            case MEDIUM -> "C";
            case LOW -> "B";
            case INFO -> "A";
        };
    }

    @Transactional(readOnly = true)
    public List<RunSummary> listSummaries() {
        return repository.findAllByOrderByStartedAtDesc().stream()
                .map(r -> new RunSummary(r.getId(), r.getProjectPath(), r.getStatus(),
                        r.getStartedAt(), r.getFinishedAt(), r.getScannedFiles(),
                        r.getTotalFindings(), r.getLlmProvider(), r.getLlmModel()))
                .toList();
    }

    /** Полный отчёт прогона в доменном виде (для JSON-ответа). */
    @Transactional(readOnly = true)
    public Optional<AnalysisReport> getReport(String runId) {
        return repository.findWithFindingsById(runId).map(this::toReport);
    }

    @Transactional(readOnly = true)
    public Optional<RunStatus> statusOf(String runId) {
        return repository.findById(runId).map(ScanRun::getStatus);
    }

    // --- маппинг ---

    private FindingEntity toEntity(Finding f) {
        FindingEntity e = new FindingEntity();
        e.setRuleId(f.getRuleId());
        e.setRuleName(f.getRuleName());
        e.setCategory(f.getCategory());
        e.setCwe(f.getCwe());
        e.setBaseSeverity(f.getBaseSeverity());
        e.setLlmSeverity(f.getLlmSeverity());
        e.setFile(f.getFile());
        e.setLine(f.getLine());
        e.setSnippet(trim(f.getSnippet(), 3900));
        e.setReachable(f.getReachable());
        e.setDataFlow(trim(f.getDataFlow(), 950));
        e.setExploitability(f.getExploitability());
        e.setConfidence(f.getConfidence());
        e.setFalsePositive(f.isFalsePositive());
        e.setRationale(trim(f.getRationale(), 3900));
        e.setRemediation(trim(f.getRemediation(), 3900));
        e.setPriorityScore(f.getPriorityScore());
        e.setRank(f.getRank());
        e.setNewFinding(f.getNewFinding());
        return e;
    }

    private AnalysisReport toReport(ScanRun run) {
        List<Finding> findings = run.getFindings().stream().map(this::toFinding).toList();
        AnalysisReport report = new AnalysisReport();
        report.setProjectPath(run.getProjectPath());
        report.setStartedAt(run.getStartedAt());
        report.setFinishedAt(run.getFinishedAt());
        report.setScannedFiles(run.getScannedFiles());
        report.setLlmProvider(run.getLlmProvider());
        report.setLlmModel(run.getLlmModel());
        report.setTotalFindings(run.getTotalFindings());
        report.setBySeverity(countBy(findings, f -> f.effectiveSeverity().name()));
        report.setByCategory(countBy(findings, f -> f.getCategory().name()));
        report.setFindings(findings);
        return report;
    }

    private Finding toFinding(FindingEntity e) {
        Finding f = new Finding(String.valueOf(e.getId()), e.getRuleId(), e.getRuleName(),
                e.getCategory(), e.getCwe(), e.getBaseSeverity(), e.getFile(), e.getLine(), e.getSnippet());
        f.setReachable(e.getReachable());
        f.setDataFlow(e.getDataFlow());
        f.setLlmSeverity(e.getLlmSeverity());
        f.setExploitability(e.getExploitability());
        f.setConfidence(e.getConfidence());
        f.setFalsePositive(e.isFalsePositive());
        f.setRationale(e.getRationale());
        f.setRemediation(e.getRemediation());
        f.setPriorityScore(e.getPriorityScore());
        f.setRank(e.getRank());
        f.setNewFinding(e.getNewFinding());
        return f;
    }

    private Map<String, Long> countBy(List<Finding> findings, Function<Finding, String> key) {
        return findings.stream().collect(Collectors.groupingBy(key, LinkedHashMap::new, Collectors.counting()));
    }

    private static String trim(String s, int max) {
        if (s == null) {
            return null;
        }
        return s.length() > max ? s.substring(0, max) : s;
    }
}
