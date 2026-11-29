package kz.kaznitu.sast.llm;

import com.anthropic.client.AnthropicClient;
import com.anthropic.models.messages.Message;
import com.anthropic.models.messages.MessageCreateParams;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.model.Severity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Анализатор на основе Claude. Отправляет пачку находок в модель и получает
 * структурированную оценку (серьёзность, эксплуатируемость, уверенность,
 * признак ложного срабатывания, обоснование, рекомендация) в формате JSON.
 */
public class AnthropicLlmAnalyzer implements LlmAnalyzer {

    private static final Logger log = LoggerFactory.getLogger(AnthropicLlmAnalyzer.class);

    private static final String SYSTEM_PROMPT = """
            Ты — эксперт по безопасности приложений (AppSec) и статическому анализу кода на Spring Boot.
            Тебе дают находки предварительного сканера (правила на регулярных выражениях). Они шумные:
            часть — ложные срабатывания, часть — реальный риск.

            Для находок-стоков дан результат анализа потоков данных (taint): поле reachable
            (true — в сток дотекает пользовательский ввод, false — только константы) и dataFlow
            (источник → сток). Используй его: reachable=false обычно означает ложное срабатывание
            или низкий риск; reachable=true повышает эксплуатируемость и уверенность.

            Для КАЖДОЙ находки оцени:
            - severity: один из CRITICAL, HIGH, MEDIUM, LOW, INFO (с учётом контекста Spring Boot);
            - exploitability: целое 0..100 — насколько реально проэксплуатировать в бою;
            - confidence: целое 0..100 — уверенность, что это НЕ ложное срабатывание;
            - falsePositive: true/false;
            - rationale: 1–2 предложения по-русски, почему именно такая оценка;
            - remediation: короткая конкретная рекомендация по исправлению по-русски.

            Верни СТРОГО JSON-массив объектов с полями
            id, severity, exploitability, confidence, falsePositive, rationale, remediation.
            Без markdown, без пояснений вокруг, только JSON-массив. Поле id копируй из входа без изменений.
            """;

    private final AnthropicClient client;
    private final String model;
    private final ObjectMapper mapper = new ObjectMapper();

    public AnthropicLlmAnalyzer(AnthropicClient client, String model) {
        this.client = client;
        this.model = model;
    }

    @Override
    public String providerName() {
        return "anthropic";
    }

    @Override
    public String modelName() {
        return model;
    }

    @Override
    public Map<String, LlmAssessment> assess(List<Finding> findings) {
        Map<String, LlmAssessment> result = new HashMap<>();
        if (findings.isEmpty()) {
            return result;
        }
        try {
            String userPrompt = buildUserPrompt(findings);
            MessageCreateParams params = MessageCreateParams.builder()
                    .model(model)
                    .maxTokens(16000L)
                    .system(SYSTEM_PROMPT)
                    .addUserMessage(userPrompt)
                    .build();

            Message response = client.messages().create(params);
            String text = response.content().stream()
                    .flatMap(block -> block.text().stream())
                    .map(t -> t.text())
                    .reduce("", String::concat);

            parseInto(text, findings, result);
        } catch (Exception e) {
            // В демо не роняем анализ: при ошибке LLM вызывающий код оставит базовую серьёзность.
            log.warn("Ошибка обращения к Claude, пачка из {} находок останется с базовой оценкой: {}",
                    findings.size(), e.getMessage());
        }
        return result;
    }

    private String buildUserPrompt(List<Finding> findings) {
        StringBuilder sb = new StringBuilder();
        sb.append("Находки для оценки:\n```json\n[\n");
        for (int i = 0; i < findings.size(); i++) {
            Finding f = findings.get(i);
            sb.append("  {")
                    .append("\"id\":\"").append(f.getId()).append("\",")
                    .append("\"rule\":\"").append(escape(f.getRuleName())).append("\",")
                    .append("\"category\":\"").append(f.getCategory()).append("\",")
                    .append("\"cwe\":\"").append(f.getCwe() == null ? "" : f.getCwe()).append("\",")
                    .append("\"baseSeverity\":\"").append(f.getBaseSeverity()).append("\",")
                    .append("\"file\":\"").append(escape(f.getFile())).append("\",")
                    .append("\"line\":").append(f.getLine()).append(",")
                    .append("\"reachable\":").append(f.getReachable() == null ? "null" : f.getReachable()).append(",")
                    .append("\"dataFlow\":\"").append(escape(f.getDataFlow())).append("\",")
                    .append("\"code\":\"").append(escape(f.getSnippet())).append("\"}")
                    .append(i < findings.size() - 1 ? ",\n" : "\n");
        }
        sb.append("]\n```\n");
        return sb.toString();
    }

    private void parseInto(String text, List<Finding> batch, Map<String, LlmAssessment> result) {
        String json = extractJsonArray(text);
        if (json == null) {
            log.warn("Не удалось найти JSON-массив в ответе модели.");
            return;
        }
        try {
            JsonNode arr = mapper.readTree(json);
            if (!arr.isArray()) {
                return;
            }
            for (JsonNode node : arr) {
                String id = node.path("id").asText(null);
                if (id == null) {
                    continue;
                }
                Severity sev = Severity.fromString(node.path("severity").asText(null), Severity.MEDIUM);
                int exploit = clamp(node.path("exploitability").asInt(0));
                int confidence = clamp(node.path("confidence").asInt(50));
                boolean fp = node.path("falsePositive").asBoolean(false);
                String rationale = node.path("rationale").asText("");
                String remediation = node.path("remediation").asText("");
                result.put(id, new LlmAssessment(id, sev, exploit, confidence, fp, rationale, remediation));
            }
        } catch (Exception e) {
            log.warn("Ошибка разбора JSON от модели: {}", e.getMessage());
        }
    }

    private static String extractJsonArray(String text) {
        if (text == null) {
            return null;
        }
        int start = text.indexOf('[');
        int end = text.lastIndexOf(']');
        if (start < 0 || end <= start) {
            return null;
        }
        return text.substring(start, end + 1);
    }

    private static int clamp(int v) {
        return Math.max(0, Math.min(100, v));
    }

    private static String escape(String s) {
        if (s == null) {
            return "";
        }
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
