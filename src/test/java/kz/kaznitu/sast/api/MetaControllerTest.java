package kz.kaznitu.sast.api;

import kz.kaznitu.sast.llm.MockLlmAnalyzer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** Справочные endpoint'ы: каталог правил и список LLM-провайдеров. */
class MetaControllerTest {

    private final MetaController controller = new MetaController(new MockLlmAnalyzer());

    @Test
    @DisplayName("GET /api/rules отдаёт все 24 правила, включая новые SAST-012…SAST-019")
    void rulesEndpoint() {
        List<Map<String, Object>> rules = controller.rules();
        assertEquals(24, rules.size());
        List<Object> ids = rules.stream().map(m -> m.get("id")).toList();
        assertTrue(ids.contains("SAST-012"));
        assertTrue(ids.contains("SAST-019"));
        assertTrue(ids.contains("SAST-104"));
    }

    @Test
    @DisplayName("GET /api/llm/providers показывает активный mock и все поддерживаемые провайдеры")
    @SuppressWarnings("unchecked")
    void providersEndpoint() {
        Map<String, Object> res = controller.providers();
        assertEquals("mock", res.get("activeProvider"));
        assertEquals("heuristic-rules", res.get("activeModel"));

        List<Map<String, Object>> providers = (List<Map<String, Object>>) res.get("providers");
        assertTrue(providers.size() >= 12);
        List<Object> ids = providers.stream().map(m -> m.get("id")).toList();
        assertTrue(ids.containsAll(List.of("mock", "anthropic", "openai", "openrouter",
                "deepseek", "groq", "gemini", "mistral", "ollama", "openai-compatible")));
        Map<String, Object> mock = providers.stream()
                .filter(m -> "mock".equals(m.get("id"))).findFirst().orElseThrow();
        assertEquals(Boolean.TRUE, mock.get("active"));
        Map<String, Object> openai = providers.stream()
                .filter(m -> "openai".equals(m.get("id"))).findFirst().orElseThrow();
        assertEquals(Boolean.TRUE, openai.get("openAiCompatible"));
    }
}
