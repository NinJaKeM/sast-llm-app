package kz.kaznitu.sast.scanner;

import kz.kaznitu.sast.llm.MockLlmAnalyzer;
import kz.kaznitu.sast.llm.LlmAssessment;
import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.prioritization.PrioritizationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Интеграционный тест конвейера на уязвимом примере:
 * сканирование (AST + taint) → mock-LLM → приоритизация.
 * Воспроизводит документированный результат (3 файла, 21 сигнал)
 * и ключевую особенность работы — различение достижимых и недостижимых стоков.
 */
class ScannerPipelineTest {

    private static final Path SAMPLE = Path.of("samples/vulnerable-springboot");

    private ProjectScanner scanner;

    @BeforeEach
    void setUp() {
        assertTrue(Files.exists(SAMPLE),
                "Каталог примера не найден: " + SAMPLE.toAbsolutePath());
        scanner = new ProjectScanner("java,properties,yml,yaml,xml", 1_048_576L);
    }

    @Test
    @DisplayName("Скан уязвимого примера: 3 файла, 21 сигнал, обе категории")
    void scanProducesDocumentedSignals() throws IOException {
        ProjectScanner.ScanResult result = scanner.scan(SAMPLE);
        assertEquals(3, result.scannedFiles);
        assertEquals(21, result.findings.size());

        assertTrue(result.findings.stream().anyMatch(f -> f.getCategory() == Category.SECURITY));
        assertTrue(result.findings.stream().anyMatch(f -> f.getCategory() == Category.TECH_DEBT));
        assertTrue(result.findings.stream().anyMatch(f -> "SAST-001".equals(f.getRuleId())),
                "Ожидалась находка SQL-инъекции SAST-001");
    }

    @Test
    @DisplayName("Taint: одно правило SAST-001 даёт и достижимые, и недостижимые вердикты")
    void taintSeparatesReachableFromConstant() throws IOException {
        List<Finding> sqli = scanner.scan(SAMPLE).findings.stream()
                .filter(f -> "SAST-001".equals(f.getRuleId()))
                .toList();
        assertTrue(sqli.size() >= 2, "Ожидалось несколько срабатываний SAST-001");
        assertTrue(sqli.stream().anyMatch(f -> Boolean.TRUE.equals(f.getReachable())),
                "Нет ни одного достижимого стока (getUser/search)");
        assertTrue(sqli.stream().anyMatch(f -> Boolean.FALSE.equals(f.getReachable())),
                "Нет ни одного недостижимого стока (stats/safe)");
    }

    @Test
    @DisplayName("Полный конвейер: достижимая SQLi приоритетнее недостижимой")
    void reachableSqliRanksAboveConstantSqli() throws IOException {
        List<Finding> findings = scanner.scan(SAMPLE).findings;

        // mock-LLM оценивает находки (как в AnalysisService)
        MockLlmAnalyzer llm = new MockLlmAnalyzer();
        Map<String, LlmAssessment> assessments = llm.assess(findings);
        for (Finding f : findings) {
            LlmAssessment a = assessments.get(f.getId());
            if (a != null) {
                f.setLlmSeverity(a.severity());
                f.setExploitability(a.exploitability());
                f.setConfidence(a.confidence());
                f.setFalsePositive(a.falsePositive());
            }
        }
        new PrioritizationService().prioritize(findings);

        // список отсортирован по убыванию балла
        for (int i = 1; i < findings.size(); i++) {
            assertTrue(findings.get(i - 1).getPriorityScore() >= findings.get(i).getPriorityScore(),
                    "Список должен быть отсортирован по убыванию приоритета");
        }
        assertEquals(1, findings.get(0).getRank());

        double reachable = findings.stream()
                .filter(f -> "SAST-001".equals(f.getRuleId()) && Boolean.TRUE.equals(f.getReachable()))
                .mapToDouble(Finding::getPriorityScore).max().orElseThrow();
        double constant = findings.stream()
                .filter(f -> "SAST-001".equals(f.getRuleId()) && Boolean.FALSE.equals(f.getReachable()))
                .mapToDouble(Finding::getPriorityScore).max().orElseThrow();
        assertTrue(reachable > constant,
                "Достижимая SQLi (" + reachable + ") должна быть приоритетнее недостижимой (" + constant + ")");
    }
}
