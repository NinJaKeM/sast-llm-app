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
 * Shared LLM provider logic: system prompt, user prompt with findings,
 * and parsing of the structured JSON response.
 */
public final class LlmSupport {

    private static final Logger log = LoggerFactory.getLogger(LlmSupport.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    public static final String SYSTEM_PROMPT = """
            You are an application security (AppSec) and static analysis expert for Spring Boot code.
            You receive findings from a preliminary scanner (regex and AST rules). They are noisy:
            some are false positives, some are real risk.

            For sink findings you get the data-flow (taint) verdict: field reachable
            (true - user input flows into the sink, false - only constants do) and dataFlow
            (source -> sink). Use it: reachable=false usually means a false positive or low risk;
            reachable=true raises exploitability and confidence.
            Field context (when present) contains several surrounding code/config lines around the finding
            with line numbers; the finding line is marked with '>'. Use the context to tell a real
            vulnerability from a benign match.

            For EACH finding assess:
            - severity: one of CRITICAL, HIGH, MEDIUM, LOW, INFO (consider Spring Boot context);
            - exploitability: integer 0..100 - how realistic exploitation is in production;
            - confidence: integer 0..100 - confidence that this is NOT a false positive;
            - falsePositive: true/false;
            - rationale: 1-2 sentences in English explaining the assessment;
            - remediation: a short concrete fix recommendation in English.

            Return STRICTLY a JSON array of objects with fields
            id, severity, exploitability, confidence, falsePositive, rationale, remediation.
            No markdown, no surrounding text, only the JSON array. Copy the id field from the input unchanged.
            """;

    private LlmSupport() {
    }

    /** User prompt: compact JSON array of findings in a code block. */
    public static String buildUserPrompt(List<Finding> findings) {
        StringBuilder sb = new StringBuilder();
        sb.append("Findings to assess:\n```json\n[\n");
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

    /** Full JSON string escaping (quotes, backslashes, newlines, control characters). */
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
     * Parses the model response into assessments keyed by finding id.
     * Tolerant to markdown fences and surrounding text.
     */
    public static Map<String, LlmAssessment> parseAssessments(String text) {
        Map<String, LlmAssessment> result = new HashMap<>();
        String json = extractJsonArray(text);
        if (json == null) {
            log.warn("No JSON array found in model response.");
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
            log.warn("Failed to parse JSON from model: {}", e.getMessage());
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
     * Extracts the first JSON array from the response (string- and bracket-aware)
     * so the model may reply in a markdown block or with surrounding explanation.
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
