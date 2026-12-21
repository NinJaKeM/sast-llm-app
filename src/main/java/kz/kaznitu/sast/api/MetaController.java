package kz.kaznitu.sast.api;

import kz.kaznitu.sast.llm.LlmAnalyzer;
import kz.kaznitu.sast.llm.LlmProvider;
import kz.kaznitu.sast.scanner.Rule;
import kz.kaznitu.sast.scanner.RuleCatalog;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Справочные endpoint'ы: каталог правил и поддерживаемые LLM-провайдеры.
 */
@RestController
@RequestMapping("/api")
public class MetaController {

    private final LlmAnalyzer llmAnalyzer;

    public MetaController(LlmAnalyzer llmAnalyzer) {
        this.llmAnalyzer = llmAnalyzer;
    }

    /** Каталог правил обнаружения. */
    @GetMapping("/rules")
    public List<Map<String, Object>> rules() {
        List<Map<String, Object>> result = new ArrayList<>();
        for (Rule r : RuleCatalog.rules()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.id());
            m.put("name", r.name());
            m.put("category", r.category());
            m.put("cwe", r.cwe());
            m.put("severity", r.severity());
            result.add(m);
        }
        return result;
    }

    /** Активный LLM-провайдер и список поддерживаемых провайдеров. */
    @GetMapping("/llm/providers")
    public Map<String, Object> providers() {
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("activeProvider", llmAnalyzer.providerName());
        res.put("activeModel", llmAnalyzer.modelName());

        List<Map<String, Object>> list = new ArrayList<>();
        for (LlmProvider p : LlmProvider.supported()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", p.id());
            m.put("title", p.title());
            m.put("defaultModel", p.defaultModel());
            m.put("defaultBaseUrl", p.defaultBaseUrl());
            m.put("apiKeyEnv", p.apiKeyEnv());
            m.put("requiresKey", p.requiresKey());
            m.put("openAiCompatible", p.isOpenAiCompatible());
            m.put("active", p.id().equals(llmAnalyzer.providerName()));
            list.add(m);
        }
        res.put("providers", list);
        return res;
    }
}
