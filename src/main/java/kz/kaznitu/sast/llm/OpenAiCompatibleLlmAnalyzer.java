package kz.kaznitu.sast.llm;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import kz.kaznitu.sast.model.Finding;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Универсальный анализатор для любого OpenAI-совместимого API
 * ({@code POST {baseUrl}/chat/completions}): OpenAI, OpenRouter, DeepSeek, Groq,
 * Gemini (OpenAI-совместимый endpoint), Mistral, Ollama, LM Studio, vLLM,
 * корпоративные шлюзы и т.п. Использует только JDK HttpClient и Jackson.
 */
public class OpenAiCompatibleLlmAnalyzer implements LlmAnalyzer {

    private static final Logger log = LoggerFactory.getLogger(OpenAiCompatibleLlmAnalyzer.class);

    private static final int MAX_ATTEMPTS = 2;
    private static final long RETRY_DELAY_MS = 600;

    private final String providerName;
    private final String baseUrl;
    private final String apiKey;
    private final String model;
    private final int timeoutSeconds;
    private final int maxTokens;
    private final HttpClient http;
    private final ObjectMapper mapper = new ObjectMapper();

    public OpenAiCompatibleLlmAnalyzer(String providerName, String baseUrl, String apiKey,
                                       String model, int timeoutSeconds, int maxTokens) {
        this.providerName = providerName;
        this.baseUrl = stripTrailingSlash(baseUrl);
        this.apiKey = apiKey;
        this.model = model;
        this.timeoutSeconds = Math.max(1, timeoutSeconds);
        this.maxTokens = Math.max(1, maxTokens);
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(this.timeoutSeconds))
                .build();
    }

    @Override
    public String providerName() {
        return providerName;
    }

    @Override
    public String modelName() {
        return model;
    }

    /** Полный URL endpoint чата (удобно для диагностики и тестов). */
    public String endpoint() {
        return baseUrl + "/chat/completions";
    }

    @Override
    public Map<String, LlmAssessment> assess(List<Finding> findings) {
        Map<String, LlmAssessment> empty = new LinkedHashMap<>();
        if (findings.isEmpty()) {
            return empty;
        }
        try {
            String requestBody = buildRequestBody(findings);
            HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(URI.create(endpoint()))
                    .timeout(Duration.ofSeconds(timeoutSeconds))
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(requestBody, StandardCharsets.UTF_8));
            if (apiKey != null && !apiKey.isBlank()) {
                reqBuilder.header("Authorization", "Bearer " + apiKey);
            }

            HttpResponse<String> response = sendWithRetry(reqBuilder.build());
            if (response.statusCode() / 100 != 2) {
                log.warn("LLM-провайдер {} вернул HTTP {}: {}",
                        providerName, response.statusCode(), truncate(response.body(), 300));
                return empty;
            }
            String text = extractContent(response.body());
            if (text == null) {
                log.warn("LLM-провайдер {} вернул ответ без choices[0].message.content", providerName);
                return empty;
            }
            return LlmSupport.parseAssessments(text);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("Обращение к LLM-провайдеру {} прервано", providerName);
            return empty;
        } catch (Exception e) {
            // Как и для Anthropic: при ошибке пачка остаётся с базовой серьёзностью.
            log.warn("Ошибка обращения к LLM-провайдеру {} ({}), пачка из {} находок останется с базовой оценкой: {}",
                    providerName, endpoint(), findings.size(), e.getMessage());
            return empty;
        }
    }

    private String buildRequestBody(List<Finding> findings) throws Exception {
        Map<String, Object> system = Map.of("role", "system", "content", LlmSupport.SYSTEM_PROMPT);
        Map<String, Object> user = Map.of("role", "user", "content", LlmSupport.buildUserPrompt(findings));
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("model", model);
        root.put("temperature", 0.1);
        root.put("max_tokens", maxTokens);
        root.put("messages", List.of(system, user));
        return mapper.writeValueAsString(root);
    }

    private HttpResponse<String> sendWithRetry(HttpRequest request) throws Exception {
        HttpResponse<String> response = null;
        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int status = response.statusCode();
            boolean retryable = status == 429 || status >= 500;
            if (!retryable || attempt == MAX_ATTEMPTS) {
                return response;
            }
            log.info("LLM-провайдер {} вернул HTTP {}, повтор запроса ({}/{})",
                    providerName, status, attempt + 1, MAX_ATTEMPTS);
            try {
                Thread.sleep(RETRY_DELAY_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return response;
            }
        }
        return response;
    }

    /** Достаёт текст ответа из OpenAI-совместимого JSON. */
    private String extractContent(String body) {
        try {
            JsonNode root = mapper.readTree(body);
            JsonNode choice = root.path("choices").path(0);
            JsonNode content = choice.path("message").path("content");
            if (content.isTextual()) {
                return content.asText();
            }
            // Некоторые провайдеры отдают content массивом частей {type, text}.
            if (content.isArray()) {
                StringBuilder sb = new StringBuilder();
                for (JsonNode part : content) {
                    if (part.isTextual()) {
                        sb.append(part.asText());
                    } else if (part.has("text")) {
                        sb.append(part.path("text").asText(""));
                    }
                }
                return sb.toString();
            }
            if (choice.path("text").isTextual()) {
                return choice.path("text").asText();
            }
        } catch (Exception e) {
            log.warn("Не удалось разобрать ответ LLM-провайдера {}: {}", providerName, e.getMessage());
        }
        return null;
    }

    private static String stripTrailingSlash(String url) {
        if (url == null) {
            return "";
        }
        String u = url.trim();
        while (u.endsWith("/")) {
            u = u.substring(0, u.length() - 1);
        }
        return u;
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() > max ? s.substring(0, max) + "…" : s;
    }
}
