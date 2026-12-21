package kz.kaznitu.sast.llm;

import com.anthropic.client.okhttp.AnthropicOkHttpClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.List;
import java.util.Map;

/**
 * Выбор анализатора LLM по настройке {@code sast.llm.provider}:
 * <ul>
 *   <li>{@code auto} — первый провайдер, для которого найден ключ (Anthropic → OpenAI →
 *       OpenRouter → DeepSeek → Groq → Gemini → Mistral), иначе локальный/совместимый
 *       при заданном {@code base-url} и {@code api-key}, иначе mock;</li>
 *   <li>{@code mock} — всегда эвристика, без сети;</li>
 *   <li>{@code anthropic} — Claude через официальный SDK;</li>
 *   <li>{@code openai}, {@code openrouter}, {@code deepseek}, {@code groq}, {@code gemini},
 *       {@code mistral}, {@code ollama}, {@code lmstudio}, {@code vllm},
 *       {@code openai-compatible} — любой OpenAI-совместимый API.</li>
 * </ul>
 * Общие настройки: {@code sast.llm.model}, {@code sast.llm.base-url},
 * {@code sast.llm.api-key}, {@code sast.llm.timeout-seconds}, {@code sast.llm.max-tokens}.
 */
@Configuration
public class LlmConfig {

    private static final Logger log = LoggerFactory.getLogger(LlmConfig.class);

    /** Порядок выбора провайдера в режиме auto при наличии ключа в окружении. */
    private static final List<LlmProvider> AUTO_ORDER = List.of(
            LlmProvider.ANTHROPIC, LlmProvider.OPENAI, LlmProvider.OPENROUTER,
            LlmProvider.DEEPSEEK, LlmProvider.GROQ, LlmProvider.GEMINI, LlmProvider.MISTRAL);

    @Bean
    public LlmAnalyzer llmAnalyzer(
            @Value("${sast.llm.provider:auto}") String provider,
            @Value("${sast.llm.model:}") String model,
            @Value("${sast.llm.base-url:}") String baseUrl,
            @Value("${sast.llm.api-key:}") String apiKey,
            @Value("${sast.llm.timeout-seconds:60}") int timeoutSeconds,
            @Value("${sast.llm.max-tokens:4096}") int maxTokens) {
        return create(provider, model, baseUrl, apiKey, timeoutSeconds, maxTokens, System.getenv());
    }

    /** Фабрика анализатора (выделена для тестируемости без переменных окружения). */
    public static LlmAnalyzer create(String provider, String model, String baseUrl, String apiKey,
                                     int timeoutSeconds, int maxTokens, Map<String, String> env) {
        String requested = blankToNull(provider);
        requested = requested == null ? "auto" : requested.trim().toLowerCase();

        LlmProvider resolved;
        if ("auto".equals(requested)) {
            resolved = resolveAuto(baseUrl, apiKey, env);
        } else {
            resolved = LlmProvider.fromId(requested).orElse(null);
            if (resolved == null) {
                log.warn("Неизвестный LLM-провайдер '{}' — используется mock. Доступны: {}",
                        requested, LlmProvider.supported().stream().map(LlmProvider::id).toList());
                resolved = LlmProvider.MOCK;
            }
        }

        if (resolved == LlmProvider.MOCK) {
            log.info("LLM-провайдер: mock (эвристика, без обращения к сети).");
            return new MockLlmAnalyzer();
        }

        String effectiveModel = firstNonBlank(model, resolved.defaultModel());
        String configuredKey = blankToNull(apiKey);
        String envKey = resolved.apiKeyEnv() != null ? blankToNull(env.get(resolved.apiKeyEnv())) : null;
        String genericEnvKey = blankToNull(env.get("SAST_LLM_API_KEY"));
        String effectiveKey = firstNonBlank(configuredKey, envKey, genericEnvKey);

        if (resolved == LlmProvider.ANTHROPIC) {
            if (effectiveKey == null) {
                log.warn("Провайдер anthropic выбран, но API-ключ не задан (ANTHROPIC_API_KEY / SAST_LLM_API_KEY) — переключаюсь на mock.");
                return new MockLlmAnalyzer();
            }
            if (effectiveModel == null) {
                effectiveModel = "claude-opus-5-5";
            }
            log.info("LLM-провайдер: anthropic, модель {}", effectiveModel);
            return new AnthropicLlmAnalyzer(
                    AnthropicOkHttpClient.builder().apiKey(effectiveKey).build(), effectiveModel);
        }

        // OpenAI-совместимые провайдеры
        String effectiveBaseUrl = firstNonBlank(baseUrl, resolved.defaultBaseUrl());
        if (effectiveBaseUrl == null) {
            log.warn("Для провайдера {} не задан base-url (sast.llm.base-url / SAST_LLM_BASE_URL) — переключаюсь на mock.",
                    resolved.id());
            return new MockLlmAnalyzer();
        }
        if (resolved.requiresKey() && effectiveKey == null) {
            log.warn("Провайдер {} выбран, но API-ключ не задан ({} / SAST_LLM_API_KEY) — переключаюсь на mock.",
                    resolved.id(), resolved.apiKeyEnv());
            return new MockLlmAnalyzer();
        }
        if (effectiveModel == null || effectiveModel.isBlank()) {
            log.warn("Для провайдера {} не задана модель (sast.llm.model / SAST_LLM_MODEL) — переключаюсь на mock.",
                    resolved.id());
            return new MockLlmAnalyzer();
        }
        // Локальным серверам ключ обычно не нужен, но некоторые требуют непустой заголовок.
        String keyForHeader = effectiveKey != null ? effectiveKey : "not-needed";

        log.info("LLM-провайдер: {} ({}), модель {}, endpoint {}",
                resolved.id(), resolved.title(), effectiveModel, effectiveBaseUrl);
        return new OpenAiCompatibleLlmAnalyzer(
                resolved.id(), effectiveBaseUrl, keyForHeader, effectiveModel.trim(), timeoutSeconds, maxTokens);
    }

    private static LlmProvider resolveAuto(String baseUrl, String apiKey, Map<String, String> env) {
        for (LlmProvider p : AUTO_ORDER) {
            if (p.apiKeyEnv() != null && blankToNull(env.get(p.apiKeyEnv())) != null) {
                return p;
            }
        }
        // Явно заданный совместимый endpoint (например, свой шлюз или локальный сервер).
        if (blankToNull(baseUrl) != null
                && (blankToNull(apiKey) != null || blankToNull(env.get("SAST_LLM_API_KEY")) != null)) {
            return LlmProvider.OPENAI_COMPATIBLE;
        }
        return LlmProvider.MOCK;
    }

    private static String blankToNull(String s) {
        return (s == null || s.isBlank()) ? null : s.trim();
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v.trim();
            }
        }
        return null;
    }
}
