package kz.kaznitu.sast.llm;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Поддерживаемые LLM-провайдеры.
 *
 * <p>Все провайдеры, кроме {@link #ANTHROPIC} и {@link #MOCK}, работают через
 * один и тот же OpenAI-совместимый протокол {@code POST {baseUrl}/chat/completions}
 * (его поддерживают OpenAI, OpenRouter, DeepSeek, Groq, Gemini, Mistral, Ollama,
 * LM Studio, vLLM и любой собственный шлюз).</p>
 *
 * @param id              идентификатор для настройки {@code sast.llm.provider}
 * @param title           человекочитаемое название
 * @param defaultBaseUrl  базовый URL по умолчанию (null — задаётся пользователем)
 * @param defaultModel    модель по умолчанию, если не задана явно
 * @param apiKeyEnv       переменная окружения с API-ключом (null — ключ не нужен)
 * @param requiresKey     обязателен ли API-ключ для работы провайдера
 */
public enum LlmProvider {

    MOCK("mock", "Автономная эвристика (без сети)",
            null, "heuristic-rules", null, false),

    ANTHROPIC("anthropic", "Anthropic Claude",
            null, "claude-opus-5-5", "ANTHROPIC_API_KEY", true),

    OPENAI("openai", "OpenAI",
            "https://api.openai.com/v1", "gpt-4o-mini", "OPENAI_API_KEY", true),

    OPENROUTER("openrouter", "OpenRouter",
            "https://openrouter.ai/api/v1", "openai/gpt-4o-mini", "OPENROUTER_API_KEY", true),

    DEEPSEEK("deepseek", "DeepSeek",
            "https://api.deepseek.com/v1", "deepseek-chat", "DEEPSEEK_API_KEY", true),

    GROQ("groq", "Groq",
            "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile", "GROQ_API_KEY", true),

    GEMINI("gemini", "Google Gemini (OpenAI-совместимый API)",
            "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.0-flash", "GEMINI_API_KEY", true),

    MISTRAL("mistral", "Mistral AI",
            "https://api.mistral.ai/v1", "mistral-small-latest", "MISTRAL_API_KEY", true),

    OLLAMA("ollama", "Ollama (локально)",
            "http://localhost:11434/v1", "llama3.1", null, false),

    LMSTUDIO("lmstudio", "LM Studio (локально)",
            "http://localhost:1234/v1", "local-model", null, false),

    VLLM("vllm", "vLLM (локально)",
            "http://localhost:8000/v1", "default", null, false),

    OPENAI_COMPATIBLE("openai-compatible", "Любой OpenAI-совместимый API",
            null, "", "SAST_LLM_API_KEY", false);

    private final String id;
    private final String title;
    private final String defaultBaseUrl;
    private final String defaultModel;
    private final String apiKeyEnv;
    private final boolean requiresKey;

    LlmProvider(String id, String title, String defaultBaseUrl, String defaultModel,
                String apiKeyEnv, boolean requiresKey) {
        this.id = id;
        this.title = title;
        this.defaultBaseUrl = defaultBaseUrl;
        this.defaultModel = defaultModel;
        this.apiKeyEnv = apiKeyEnv;
        this.requiresKey = requiresKey;
    }

    public String id() { return id; }
    public String title() { return title; }
    public String defaultBaseUrl() { return defaultBaseUrl; }
    public String defaultModel() { return defaultModel; }
    public String apiKeyEnv() { return apiKeyEnv; }
    public boolean requiresKey() { return requiresKey; }

    /** Использует ли провайдер OpenAI-совместимый протокол chat/completions. */
    public boolean isOpenAiCompatible() {
        return this != MOCK && this != ANTHROPIC;
    }

    public static List<LlmProvider> supported() {
        return Arrays.asList(values());
    }

    /** Разбор идентификатора провайдера (регистр и пробелы не важны, есть псевдонимы). */
    public static Optional<LlmProvider> fromId(String raw) {
        if (raw == null || raw.isBlank()) {
            return Optional.empty();
        }
        String id = raw.trim().toLowerCase(Locale.ROOT).replace('_', '-');
        return switch (id) {
            case "claude", "anthropic-claude" -> Optional.of(ANTHROPIC);
            case "openai-compatible", "compatible", "custom", "openai-api", "openai-compat" ->
                    Optional.of(OPENAI_COMPATIBLE);
            case "local" -> Optional.of(OLLAMA);
            default -> Arrays.stream(values())
                    .filter(p -> p.id.equals(id))
                    .findFirst();
        };
    }
}
