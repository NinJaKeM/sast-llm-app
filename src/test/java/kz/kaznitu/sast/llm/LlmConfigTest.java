package kz.kaznitu.sast.llm;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** Проверяет выбор LLM-провайдера и фолбэк на mock. */
class LlmConfigTest {

    private LlmAnalyzer create(String provider, String model, String baseUrl, String apiKey,
                               Map<String, String> env) {
        return LlmConfig.create(provider, model, baseUrl, apiKey, 10, 512, env);
    }

    @Test
    @DisplayName("auto без ключей → mock")
    void autoWithoutKeysFallsBackToMock() {
        LlmAnalyzer a = create("auto", "", "", "", Map.of());
        assertEquals("mock", a.providerName());
    }

    @Test
    @DisplayName("auto видит OPENAI_API_KEY и выбирает openai")
    void autoPicksOpenAiByEnvKey() {
        LlmAnalyzer a = create("auto", "gpt-4o-mini", "", "",
                Map.of("OPENAI_API_KEY", "sk-test"));
        assertEquals("openai", a.providerName());
        assertEquals("gpt-4o-mini", a.modelName());
        assertInstanceOf(OpenAiCompatibleLlmAnalyzer.class, a);
    }

    @Test
    @DisplayName("auto: ANTHROPIC_API_KEY имеет приоритет над OPENAI_API_KEY")
    void autoPrefersAnthropic() {
        LlmAnalyzer a = create("auto", "", "", "",
                Map.of("ANTHROPIC_API_KEY", "sk-ant-test", "OPENAI_API_KEY", "sk-openai"));
        assertEquals("anthropic", a.providerName());
        assertEquals("claude-opus-5-5", a.modelName());
    }

    @Test
    @DisplayName("Явный провайдер без ключа → mock")
    void explicitProviderWithoutKeyFallsBackToMock() {
        assertEquals("mock", create("openai", "gpt-4o-mini", "", "", Map.of()).providerName());
        assertEquals("mock", create("anthropic", "", "", "", Map.of()).providerName());
    }

    @Test
    @DisplayName("Локальная Ollama не требует ключа и использует base-url по умолчанию")
    void ollamaLocalProvider() {
        LlmAnalyzer a = create("ollama", "", "", "", Map.of());
        assertEquals("ollama", a.providerName());
        assertEquals("llama3.1", a.modelName());
        OpenAiCompatibleLlmAnalyzer oa = assertInstanceOf(OpenAiCompatibleLlmAnalyzer.class, a);
        assertEquals("http://localhost:11434/v1/chat/completions", oa.endpoint());
    }

    @Test
    @DisplayName("openai-compatible использует заданные base-url, api-key и model")
    void customCompatibleEndpoint() {
        LlmAnalyzer a = create("openai-compatible", "my-model", "http://localhost:9000/v1/", "secret", Map.of());
        assertEquals("openai-compatible", a.providerName());
        assertEquals("my-model", a.modelName());
        OpenAiCompatibleLlmAnalyzer oa = assertInstanceOf(OpenAiCompatibleLlmAnalyzer.class, a);
        assertEquals("http://localhost:9000/v1/chat/completions", oa.endpoint());
    }

    @Test
    @DisplayName("Без base-url провайдер openai-compatible деградирует до mock")
    void compatibleWithoutBaseUrlFallsBackToMock() {
        assertEquals("mock", create("openai-compatible", "my-model", "", "", Map.of()).providerName());
    }

    @Test
    @DisplayName("Неизвестный провайдер → mock, без исключения")
    void unknownProviderFallsBackToMock() {
        assertEquals("mock", create("no-such-llm", "", "", "", Map.of()).providerName());
    }

    @Test
    @DisplayName("Псевдоним claude распознаётся как anthropic")
    void aliasResolved() {
        assertEquals(LlmProvider.ANTHROPIC, LlmProvider.fromId("claude").orElseThrow());
        assertEquals(LlmProvider.OPENAI_COMPATIBLE, LlmProvider.fromId("custom").orElseThrow());
        assertTrue(LlmProvider.fromId("nope").isEmpty());
    }
}
