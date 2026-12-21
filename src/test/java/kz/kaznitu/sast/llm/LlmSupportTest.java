package kz.kaznitu.sast.llm;

import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.model.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** Проверяет общий разбор ответов LLM и экранирование промпта. */
class LlmSupportTest {

    @Test
    @DisplayName("escape корректно экранирует кавычки, слэши, переводы строк и управляющие символы")
    void escapeJson() {
        assertEquals("a\\\"b\\\\c\\nd\\te", LlmSupport.escape("a\"b\\c\nd\te"));
        assertEquals("", LlmSupport.escape(null));
        assertEquals("\\u0001", LlmSupport.escape("\u0001"));
    }

    @Test
    @DisplayName("extractJsonArray выделяет массив из markdown-обёртки и учитывает скобки в строках")
    void extractJsonArrayFromNoisyText() {
        String text = "Вот результат:\n```json\n[{\"id\":\"a\",\"rationale\":\"массив [1] и ] скобка\"}]\n```\nГотово.";
        String json = LlmSupport.extractJsonArray(text);
        assertNotNull(json);
        assertTrue(json.startsWith("[{\"id\":\"a\""));
        assertTrue(json.endsWith("}]"));
        assertNull(LlmSupport.extractJsonArray("без массива"));
    }

    @Test
    @DisplayName("parseAssessments разбирает оценки, подставляет дефолты 50 и терпим к типам")
    void parseAssessments() {
        Finding f1 = new Finding("f1", "SAST-001", "SQLi", Category.SECURITY,
                "CWE-89", Severity.HIGH, "A.java", 10, "code");
        List<Finding> findings = List.of(f1);
        String prompt = LlmSupport.buildUserPrompt(findings);
        assertTrue(prompt.contains("\"id\":\"f1\""));
        assertTrue(prompt.contains("\"reachable\":null"));
        assertFalse(prompt.contains("\"context\":"), "без контекста поле context не добавляется");

        f1.setCodeContext("> 10: code\n  11: next");
        String withContext = LlmSupport.buildUserPrompt(List.of(f1));
        assertTrue(withContext.contains("\"context\":\"> 10: code\\n  11: next\""),
                "Контекст кода должен попадать в промпт с экранированием");
        assertTrue(withContext.contains("\"code\":\"code\""));

        String reply = """
                ```json
                [
                  {"id":"f1","severity":"critical","exploitability":92,"confidence":"88",
                   "falsePositive":false,"rationale":"ok","remediation":"fix"},
                  {"id":"f2","severity":"нечто","falsePositive":true},
                  {"severity":"HIGH"}
                ]
                ```""";
        Map<String, LlmAssessment> result = LlmSupport.parseAssessments(reply);
        assertEquals(2, result.size());

        LlmAssessment a1 = result.get("f1");
        assertEquals(Severity.CRITICAL, a1.severity());
        assertEquals(92, a1.exploitability());
        assertEquals(88, a1.confidence());
        assertFalse(a1.falsePositive());
        assertEquals("fix", a1.remediation());

        LlmAssessment a2 = result.get("f2");
        assertEquals(Severity.MEDIUM, a2.severity(), "неизвестная серьёзность → MEDIUM");
        assertEquals(50, a2.exploitability(), "отсутствующее поле → 50");
        assertEquals(50, a2.confidence(), "отсутствующее поле → 50");
        assertTrue(a2.falsePositive());
    }

    @Test
    @DisplayName("parseAssessments ограничивает оценки диапазоном 0..100")
    void parseClampsValues() {
        Map<String, LlmAssessment> result = LlmSupport.parseAssessments(
                "[{\"id\":\"x\",\"severity\":\"HIGH\",\"exploitability\":150,\"confidence\":-5}]");
        assertEquals(100, result.get("x").exploitability());
        assertEquals(0, result.get("x").confidence());
    }
}
