package kz.kaznitu.sast.llm;

import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.model.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Проверяет эвристический mock-анализатор: он работает без сети и даёт
 * воспроизводимые оценки, в т.ч. с учётом вердикта taint.
 */
class MockLlmAnalyzerTest {

    private final MockLlmAnalyzer mock = new MockLlmAnalyzer();

    private Finding security(Severity sev) {
        return new Finding("s", "SAST-001", "SQLi", Category.SECURITY,
                "CWE-89", sev, "A.java", 10, "code");
    }

    @Test
    @DisplayName("Провайдер и модель — mock/heuristic-rules, без обращения к сети")
    void providerMetadata() {
        assertEquals("mock", mock.providerName());
        assertEquals("heuristic-rules", mock.modelName());
    }

    @Test
    @DisplayName("Эксплуатируемость для CRITICAL = 85, уверенность для SECURITY = 65")
    void criticalSecurityMapping() {
        Finding f = security(Severity.CRITICAL);
        LlmAssessment a = mock.assess(List.of(f)).get("s");
        assertNotNull(a);
        assertEquals(85, a.exploitability());
        assertEquals(65, a.confidence());
        assertFalse(a.falsePositive());
        assertEquals(Severity.CRITICAL, a.severity());
        assertFalse(a.remediation().isBlank());
    }

    @Test
    @DisplayName("Технический долг не эксплуатируется: exploitability ограничена 15")
    void techDebtCapped() {
        Finding f = new Finding("d", "SAST-100", "TODO", Category.TECH_DEBT,
                null, Severity.LOW, "A.java", 1, "// TODO");
        LlmAssessment a = mock.assess(List.of(f)).get("d");
        assertEquals(15, a.exploitability()); // min(20,15)
        assertEquals(75, a.confidence());
    }

    @Test
    @DisplayName("Достижимый сток повышает exploitability и confidence")
    void reachableRaisesScores() {
        Finding f = security(Severity.CRITICAL);
        f.setReachable(Boolean.TRUE);
        f.setDataFlow("name -> executeQuery");
        LlmAssessment a = mock.assess(List.of(f)).get("s");
        assertEquals(95, a.exploitability());  // 85+10
        assertEquals(85, a.confidence());      // 65+20
        assertTrue(a.rationale().contains("reachable"));
    }

    @Test
    @DisplayName("Недостижимый сток понижает exploitability и confidence")
    void notReachableLowersScores() {
        Finding f = security(Severity.CRITICAL);
        f.setReachable(Boolean.FALSE);
        LlmAssessment a = mock.assess(List.of(f)).get("s");
        assertEquals(55, a.exploitability());  // 85-30
        assertEquals(45, a.confidence());      // 65-20
    }
}
