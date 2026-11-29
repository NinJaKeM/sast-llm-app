package kz.kaznitu.sast.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import kz.kaznitu.sast.model.AnalysisReport;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.model.Severity;
import kz.kaznitu.sast.scanner.Rule;
import kz.kaznitu.sast.scanner.RuleCatalog;
import org.springframework.stereotype.Component;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Экспорт отчёта в формат SARIF 2.1.0 — его понимает GitHub Code Scanning,
 * поэтому находки подсвечиваются на вкладке Security и прямо в diff пул-реквеста.
 */
@Component
public class SarifWriter {

    private final ObjectMapper mapper;

    public SarifWriter(ObjectMapper mapper) {
        this.mapper = mapper;
    }

    public void write(AnalysisReport report, String uriPrefix, String file) throws IOException {
        mapper.writerWithDefaultPrettyPrinter().writeValue(new File(file), build(report, uriPrefix));
    }

    public Map<String, Object> build(AnalysisReport report, String uriPrefix) {
        // Описания правил (driver.rules) + индекс ruleId → позиция
        List<Map<String, Object>> rules = new ArrayList<>();
        Map<String, Integer> ruleIndex = new HashMap<>();
        int i = 0;
        for (Rule r : RuleCatalog.rules()) {
            ruleIndex.put(r.id(), i++);

            Map<String, Object> props = new LinkedHashMap<>();
            if (r.cwe() != null) {
                props.put("cwe", r.cwe());
                props.put("tags", List.of("security", "external/cwe/" + r.cwe().toLowerCase()));
            } else {
                props.put("tags", List.of("maintainability"));
            }
            props.put("category", r.category().name());
            // security-severity (0..10) управляет классификацией в GitHub
            props.put("security-severity", securitySeverity(r.severity()));

            Map<String, Object> rule = new LinkedHashMap<>();
            rule.put("id", r.id());
            rule.put("name", r.id());
            rule.put("shortDescription", Map.of("text", r.name()));
            rule.put("defaultConfiguration", Map.of("level", level(r.severity())));
            rule.put("properties", props);
            rules.add(rule);
        }

        // Результаты
        List<Map<String, Object>> results = new ArrayList<>();
        for (Finding f : report.getFindings()) {
            Map<String, Object> region = new LinkedHashMap<>();
            region.put("startLine", Math.max(1, f.getLine()));

            Map<String, Object> physical = new LinkedHashMap<>();
            physical.put("artifactLocation", Map.of("uri", uri(uriPrefix, f.getFile())));
            physical.put("region", region);

            Map<String, Object> props = new LinkedHashMap<>();
            props.put("priorityScore", f.getPriorityScore());
            props.put("severity", f.effectiveSeverity().name());
            if (f.getReachable() != null) {
                props.put("reachable", f.getReachable());
            }
            if (f.getDataFlow() != null) {
                props.put("dataFlow", f.getDataFlow());
            }
            if (f.getCwe() != null) {
                props.put("cwe", f.getCwe());
            }

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("ruleId", f.getRuleId());
            Integer ri = ruleIndex.get(f.getRuleId());
            if (ri != null) {
                result.put("ruleIndex", ri);
            }
            result.put("level", level(f.effectiveSeverity()));
            result.put("message", Map.of("text", message(f)));
            result.put("locations", List.of(Map.of("physicalLocation", physical)));
            result.put("properties", props);
            results.add(result);
        }

        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", "SAST-LLM");
        driver.put("version", "0.1.0");
        driver.put("informationUri", "https://example.local/sast-llm");
        driver.put("rules", rules);

        Map<String, Object> run = new LinkedHashMap<>();
        run.put("tool", Map.of("driver", driver));
        run.put("results", results);

        Map<String, Object> sarif = new LinkedHashMap<>();
        sarif.put("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
        sarif.put("version", "2.1.0");
        sarif.put("runs", List.of(run));
        return sarif;
    }

    private String message(Finding f) {
        StringBuilder sb = new StringBuilder();
        sb.append("[приоритет ").append(f.getPriorityScore()).append("] ").append(f.getRuleName()).append(".");
        if (Boolean.TRUE.equals(f.getReachable()) && f.getDataFlow() != null) {
            sb.append(" Поток: ").append(f.getDataFlow()).append(".");
        } else if (Boolean.FALSE.equals(f.getReachable())) {
            sb.append(" Пользовательский ввод в сток не прослеживается.");
        }
        if (f.getRemediation() != null && !f.getRemediation().isBlank()) {
            sb.append(" Рекомендация: ").append(f.getRemediation());
        }
        if (f.getCwe() != null) {
            sb.append(" (").append(f.getCwe()).append(")");
        }
        return sb.toString();
    }

    /** SARIF-уровень: критичные и высокие — error, средние — warning, остальное — note. */
    private static String level(Severity s) {
        return switch (s) {
            case CRITICAL, HIGH -> "error";
            case MEDIUM -> "warning";
            default -> "note";
        };
    }

    private static String securitySeverity(Severity s) {
        return switch (s) {
            case CRITICAL -> "9.0";
            case HIGH -> "7.5";
            case MEDIUM -> "5.0";
            case LOW -> "3.0";
            case INFO -> "1.0";
        };
    }

    private static String uri(String prefix, String file) {
        String p = prefix == null ? "" : prefix;
        String f = file == null ? "" : file.replace('\\', '/');
        if (f.startsWith("./")) {
            f = f.substring(2);
        }
        return p + f;
    }
}
