package kz.kaznitu.sast.llm;

import com.anthropic.client.AnthropicClient;
import com.anthropic.models.messages.Message;
import com.anthropic.models.messages.MessageCreateParams;
import kz.kaznitu.sast.model.Finding;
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

    private final AnthropicClient client;
    private final String model;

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
            String userPrompt = LlmSupport.buildUserPrompt(findings);
            MessageCreateParams params = MessageCreateParams.builder()
                    .model(model)
                    .maxTokens(16000L)
                    .system(LlmSupport.SYSTEM_PROMPT)
                    .addUserMessage(userPrompt)
                    .build();

            Message response = client.messages().create(params);
            String text = response.content().stream()
                    .flatMap(block -> block.text().stream())
                    .map(t -> t.text())
                    .reduce("", String::concat);

            result.putAll(LlmSupport.parseAssessments(text));
        } catch (Exception e) {
            // В демо не роняем анализ: при ошибке LLM вызывающий код оставит базовую серьёзность.
            log.warn("Ошибка обращения к Claude, пачка из {} находок останется с базовой оценкой: {}",
                    findings.size(), e.getMessage());
        }
        return result;
    }
}
