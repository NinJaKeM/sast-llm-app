package kz.kaznitu.sast.core;

import kz.kaznitu.sast.llm.LlmAnalyzer;
import kz.kaznitu.sast.llm.LlmAssessment;
import kz.kaznitu.sast.model.AnalysisReport;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.prioritization.PrioritizationService;
import kz.kaznitu.sast.scanner.ProjectScanner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Оркестратор анализа: сканирование → оценка LLM (батчами) → приоритизация → отчёт.
 */
@Service
public class AnalysisService {

    private static final Logger log = LoggerFactory.getLogger(AnalysisService.class);

    private final ProjectScanner scanner;
    private final LlmAnalyzer llm;
    private final PrioritizationService prioritization;
    private final int maxFindingsPerBatch;

    public AnalysisService(ProjectScanner scanner,
                           LlmAnalyzer llm,
                           PrioritizationService prioritization,
                           @Value("${sast.llm.max-findings-per-batch:20}") int maxFindingsPerBatch) {
        this.scanner = scanner;
        this.llm = llm;
        this.prioritization = prioritization;
        this.maxFindingsPerBatch = maxFindingsPerBatch;
    }

    public AnalysisReport analyze(Path projectPath) throws IOException {
        Instant started = Instant.now();
        log.info("Запуск анализа: {}", projectPath);

        ProjectScanner.ScanResult scan = scanner.scan(projectPath);
        List<Finding> findings = scan.findings;

        // Контекст вокруг строки находки для промпта LLM (необязательное обогащение).
        for (Finding f : findings) {
            f.setCodeContext(CodeContextReader.readContext(projectPath, f.getFile(), f.getLine(), 4, 1200));
        }

        // Оценка LLM батчами, чтобы не превышать контекст и экономить токены.
        for (int i = 0; i < findings.size(); i += maxFindingsPerBatch) {
            List<Finding> batch = findings.subList(i, Math.min(i + maxFindingsPerBatch, findings.size()));
            Map<String, LlmAssessment> assessments = llm.assess(batch);
            applyAssessments(batch, assessments);
        }

        prioritization.prioritize(findings);

        AnalysisReport report = new AnalysisReport();
        report.setProjectPath(projectPath.toString());
        report.setStartedAt(started);
        report.setFinishedAt(Instant.now());
        report.setScannedFiles(scan.scannedFiles);
        report.setLlmProvider(llm.providerName());
        report.setLlmModel(llm.modelName());
        report.setTotalFindings(findings.size());
        report.setBySeverity(countBy(findings, f -> f.effectiveSeverity().name()));
        report.setByCategory(countBy(findings, f -> f.getCategory().name()));
        report.setFindings(findings);

        log.info("Анализ завершён: {} находок, провайдер {}", findings.size(), llm.providerName());
        return report;
    }

    private void applyAssessments(List<Finding> batch, Map<String, LlmAssessment> assessments) {
        for (Finding f : batch) {
            LlmAssessment a = assessments.get(f.getId());
            if (a == null) {
                continue; // оставляем базовую серьёзность
            }
            f.setLlmSeverity(a.severity());
            f.setExploitability(a.exploitability());
            f.setConfidence(a.confidence());
            f.setFalsePositive(a.falsePositive());
            f.setRationale(a.rationale());
            f.setRemediation(a.remediation());
        }
    }

    private Map<String, Long> countBy(List<Finding> findings, java.util.function.Function<Finding, String> key) {
        return findings.stream().collect(Collectors.groupingBy(
                key, LinkedHashMap::new, Collectors.counting()));
    }
}
