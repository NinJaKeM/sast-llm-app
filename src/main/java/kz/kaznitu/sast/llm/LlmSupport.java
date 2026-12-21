package kz.kaznitu.sast.llm;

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
 * Общая часть LLM-провайдеров: системный промпт, формирование пользовательского
 * запроса с находками и разбор структурированного JSON-ответа модели.
 */
public final class LlmSupport {

    private static final Logger log = LoggerFactory.getLogger(LlmSupport.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    public static final String SYSTEM_PROMPT = """
            Ты — эксперт по безопасности приложений (AppSec) и статическому анализу кода на Spring Boot.
            Тебе дают находки предварительного сканера (правила на регулярных выражениях и AST). Они шумные:
            часть — ложные срабатывания, часть — реальный риск.

            Для находок-стоков дан результат анализа потоков данных (taint): поле reachable
            (true — в сток дотекает пользовательский ввод, false — только константы) и dataFlow
            (источник → сток). Используй его: reachable=false обычно означает ложное срабатывание
            или низкий риск; reachable=true повышает эксплуатируемость и уверенность.
            Поле context (если есть) содержит несколько соседних строк кода/конфигурации вокруг находки
            с номерами строк; строка самой находки помечена знаком «>». Используй контекст, чтобы
            отличить реальную уязвимость от безопасного совпадения.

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

    private LlmSupport() {
    }

    /** Пользовательский промпт: компактный JSON-массив находок в блоке кода. */
    public static String buildUserPrompt(List<Finding> findings) {
        StringBuilder sb = new StringBuilder();
        sb.append("Находки для оценки:\n```json\n[\n");
        for (int i = 0; i < findings.size(); i++) {
            Finding f = findings.get(i);
            sb.append("  {")
                    .append("\"id\":\"").append(escape(f.getId())).append("\",")
                    .append("\"rule\":\"").append(escape(f.getRuleName())).append("\",")
                    .append("\"category\":\"").append(f.getCategory()).append("\",")
                    .append("\"cwe\":\"").append(escape(f.getCwe())).append("\",")
                    .append("\"baseSeverity\":\"").append(f.getBaseSeverity()).append("\",")
                    .append("\"file\":\"").append(escape(f.getFile())).append("\",")
                    .append("\"line\":").append(f.getLine()).append(",")
                    .append("\"reachable\":").append(f.getReachable() == null ? "null" : f.getReachable()).append(",")
                    .append("\"dataFlow\":\"").append(escape(f.getDataFlow())).append("\",");
            if (f.getCodeContext() != null && !f.getCodeContext().isBlank()) {
                sb.append("\"context\":\"").append(escape(f.getCodeContext())).append("\",");
            }
            sb.append("\"code\":\"").append(escape(f.getSnippet())).append("\"}")
                    .append(i < findings.size() - 1 ? ",\n" : "\n");
        }
        sb.append("]\n```\n");
        return sb.toString();
    }

    /** Полное экранирование строки для JSON (кавычки, слэши, переводы строк, управляющие символы). */
    public static String escape(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    /**
     * Разбирает ответ модели в оценки по идентификаторам находок.
     * Терпим к markdown-обёртке и тексту вокруг JSON-массива.
     */
    public static Map<String, LlmAssessment> parseAssessments(String text) {
        Map<String, LlmAssessment> result = new HashMap<>();
        String json = extractJsonArray(text);
        if (json == null) {
            log.warn("Не удалось найти JSON-массив в ответе модели.");
            return result;
        }
        try {
            JsonNode arr = MAPPER.readTree(json);
            if (!arr.isArray()) {
                return result;
            }
            for (JsonNode node : arr) {
                String id = node.path("id").asText(null);
                if (id == null || id.isBlank()) {
                    continue;
                }
                Severity sev = Severity.fromString(node.path("severity").asText(null), Severity.MEDIUM);
                int exploit = clamp(intOr(node, "exploitability", 50));
                int confidence = clamp(intOr(node, "confidence", 50));
                boolean fp = node.path("falsePositive").asBoolean(false);
                String rationale = node.path("rationale").asText("");
                String remediation = node.path("remediation").asText("");
                result.put(id, new LlmAssessment(id, sev, exploit, confidence, fp, rationale, remediation));
            }
        } catch (Exception e) {
            log.warn("Ошибка разбора JSON от модели: {}", e.getMessage());
        }
        return result;
    }

    private static int intOr(JsonNode node, String field, int fallback) {
        JsonNode v = node.path(field);
        if (v.isMissingNode() || v.isNull()) {
            return fallback;
        }
        if (v.isNumber()) {
            return v.asInt(fallback);
        }
        if (v.isTextual()) {
            try {
                return Integer.parseInt(v.asText().trim());
            } catch (NumberFormatException ignored) {
                return fallback;
            }
        }
        return fallback;
    }

    /**
     * Выделяет первый JSON-массив из ответа (учитывая строки и вложенные скобки),
     * чтобы модель могла отвечать в markdown-блоке или с пояснением вокруг.
     */
    public static String extractJsonArray(String text) {
        if (text == null) {
            return null;
        }
        int start = text.indexOf('[');
        if (start < 0) {
            return null;
        }
        boolean inString = false;
        boolean escaped = false;
        int depth = 0;
        for (int i = start; i < text.length(); i++) {
            char c = text.charAt(i);
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    inString = false;
                }
                continue;
            }
            if (c == '"') {
                inString = true;
            } else if (c == '[' || c == '{') {
                depth++;
            } else if (c == ']' || c == '}') {
                depth--;
                if (depth == 0) {
                    return text.substring(start, i + 1);
                }
            }
        }
        return null;
    }

    private static int clamp(int v) {
        return Math.max(0, Math.min(100, v));
    }
}
