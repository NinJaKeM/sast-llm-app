package kz.kaznitu.sast.scanner;

import kz.kaznitu.sast.llm.LlmAssessment;
import kz.kaznitu.sast.llm.MockLlmAnalyzer;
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
 * Проверяет расширенный набор правил (SAST-012…SAST-019) и taint-вердикты
 * на примере {@code samples/vulnerable-advanced}.
 */
class AdvancedScannerTest {

    private static final Path SAMPLE = Path.of("samples/vulnerable-advanced");

    private ProjectScanner scanner;

    @BeforeEach
    void setUp() {
        assertTrue(Files.exists(SAMPLE), "Каталог примера не найден: " + SAMPLE.toAbsolutePath());
        scanner = new ProjectScanner("java,properties,yml,yaml,xml", 1_048_576L);
    }

    private List<Finding> byRule(List<Finding> all, String ruleId) {
        return all.stream().filter(f -> ruleId.equals(f.getRuleId())).toList();
    }

    @Test
    @DisplayName("Расширенный пример: обнаруживаются все новые правила SAST-011…SAST-019")
    void detectsAllAdvancedRules() throws IOException {
        List<Finding> findings = scanner.scan(SAMPLE).findings;
        for (String rule : List.of("SAST-011", "SAST-012", "SAST-013", "SAST-014",
                "SAST-015", "SAST-016", "SAST-017", "SAST-018", "SAST-019")) {
            assertFalse(byRule(findings, rule).isEmpty(), "Ожидалась находка " + rule);
        }
    }

    @Test
    @DisplayName("SSRF: достижимые URL помечены reachable, запрос с константным URL не находится")
    void ssrfTaint() throws IOException {
        List<Finding> findings = scanner.scan(SAMPLE).findings;
        List<Finding> ssrf = byRule(findings, "SAST-012");
        assertEquals(2, ssrf.size(), "Ожидались /proxy и /fetch (без /health-check)");
        assertTrue(ssrf.stream().allMatch(f -> Boolean.TRUE.equals(f.getReachable())),
                "Оба URL приходят от пользователя");
        assertTrue(ssrf.stream().anyMatch(f -> f.getLine() == 31), "restTemplate.getForObject(url, ...)");
        assertTrue(ssrf.stream().anyMatch(f -> f.getLine() == 37), "new URL(target).openStream()");
        assertTrue(ssrf.stream().noneMatch(f -> f.getLine() == 43), "константный URL не должен срабатывать");
    }

    @Test
    @DisplayName("Open redirect и SpEL: достижимые стоки, оба варианта редиректа найдены")
    void redirectAndSpel() throws IOException {
        List<Finding> findings = scanner.scan(SAMPLE).findings;

        List<Finding> redirect = byRule(findings, "SAST-013");
        assertEquals(2, redirect.size(), "sendRedirect и return redirect: + параметр");
        assertTrue(redirect.stream().allMatch(f -> Boolean.TRUE.equals(f.getReachable())));

        List<Finding> spel = byRule(findings, "SAST-014");
        assertEquals(1, spel.size());
        assertTrue(spel.get(0).getReachable());
        assertTrue(spel.get(0).getDataFlow().contains("expr"));
    }

    @Test
    @DisplayName("XXE: небезопасный парсер находится, вариант с disallow-doctype-decl — нет")
    void xxeDetectsOnlyInsecureParser() throws IOException {
        List<Finding> findings = scanner.scan(SAMPLE).findings;
        List<Finding> xxe = byRule(findings, "SAST-015");
        assertEquals(1, xxe.size(), "Должен сработать только небезопасный /xml");
        assertNull(xxe.get(0).getReachable(), "Правило XXE не taint-сток");
    }

    @Test
    @DisplayName("CORS wildcard находится, LDAP-инъекция достижима")
    void corsAndLdap() throws IOException {
        List<Finding> findings = scanner.scan(SAMPLE).findings;
        assertEquals(1, byRule(findings, "SAST-016").size());
        List<Finding> ldap = byRule(findings, "SAST-017");
        assertEquals(1, ldap.size());
        assertTrue(ldap.get(0).getReachable());
    }

    @Test
    @DisplayName("XSS через writer: сырой ввод достижим, санитайзер понижает до недостижимого")
    void xssTaintSeparatesSanitized() throws IOException {
        List<Finding> findings = scanner.scan(SAMPLE).findings;
        List<Finding> xss = byRule(findings, "SAST-018");
        assertEquals(2, xss.size());
        assertTrue(xss.stream().anyMatch(f -> Boolean.TRUE.equals(f.getReachable())),
                "/hello — сырой ввод");
        assertTrue(xss.stream().anyMatch(f -> Boolean.FALSE.equals(f.getReachable())),
                "/hello-safe — ввод прошёл sanitize()");
    }

    @Test
    @DisplayName("Path traversal через Paths.get с параметром достижим; пароль в логе найден")
    void pathAndSensitiveLog() throws IOException {
        List<Finding> findings = scanner.scan(SAMPLE).findings;
        List<Finding> path = byRule(findings, "SAST-011");
        assertEquals(1, path.size());
        assertTrue(path.get(0).getReachable());
        assertEquals(1, byRule(findings, "SAST-019").size());
    }

    @Test
    @DisplayName("Полный конвейер: достижимый SSRF приоритетнее недостижимой XSS после санитайзера")
    void reachableSinkRanksAboveSanitized() throws IOException {
        List<Finding> findings = scanner.scan(SAMPLE).findings;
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

        double reachable = findings.stream()
                .filter(f -> "SAST-012".equals(f.getRuleId()) && Boolean.TRUE.equals(f.getReachable()))
                .mapToDouble(Finding::getPriorityScore).max().orElseThrow();
        double sanitized = findings.stream()
                .filter(f -> "SAST-018".equals(f.getRuleId()) && Boolean.FALSE.equals(f.getReachable()))
                .mapToDouble(Finding::getPriorityScore).max().orElseThrow();
        assertTrue(reachable > sanitized,
                "Достижимый SSRF (" + reachable + ") должен быть выше санитайзнутой XSS (" + sanitized + ")");
    }
}
