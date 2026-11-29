package kz.kaznitu.sast.llm;

import com.anthropic.client.AnthropicClient;
import com.anthropic.client.okhttp.AnthropicOkHttpClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Выбор анализатора LLM по настройке {@code sast.llm.provider}:
 * <ul>
 *   <li>{@code auto} — Claude, если задан ANTHROPIC_API_KEY, иначе mock;</li>
 *   <li>{@code anthropic} — всегда Claude (нужен ключ);</li>
 *   <li>{@code mock} — всегда эвристика, без сети.</li>
 * </ul>
 */
@Configuration
public class LlmConfig {

    private static final Logger log = LoggerFactory.getLogger(LlmConfig.class);

    @Bean
    public LlmAnalyzer llmAnalyzer(
            @Value("${sast.llm.provider:auto}") String provider,
            @Value("${sast.llm.model:claude-opus-5-5}") String model) {

        String apiKey = System.getenv("ANTHROPIC_API_KEY");
        boolean hasKey = apiKey != null && !apiKey.isBlank();
        String resolved = provider == null ? "auto" : provider.trim().toLowerCase();

        boolean useAnthropic = switch (resolved) {
            case "anthropic" -> true;
            case "mock" -> false;
            default -> hasKey; // auto
        };

        if (useAnthropic) {
            if (!hasKey) {
                log.warn("Провайдер anthropic выбран, но ANTHROPIC_API_KEY не задан — переключаюсь на mock.");
                return new MockLlmAnalyzer();
            }
            log.info("LLM-провайдер: anthropic, модель {}", model);
            AnthropicClient client = AnthropicOkHttpClient.fromEnv();
            return new AnthropicLlmAnalyzer(client, model);
        }

        log.info("LLM-провайдер: mock (эвристика, без обращения к сети).");
        return new MockLlmAnalyzer();
    }
}
