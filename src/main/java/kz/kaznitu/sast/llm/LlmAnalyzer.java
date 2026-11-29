package kz.kaznitu.sast.llm;

import kz.kaznitu.sast.model.Finding;

import java.util.List;
import java.util.Map;

/**
 * Абстракция над LLM: получает пачку находок и возвращает их оценки,
 * сопоставленные по идентификатору находки.
 */
public interface LlmAnalyzer {

    /** Имя провайдера для отчёта: "anthropic" или "mock". */
    String providerName();

    /** Имя модели для отчёта. */
    String modelName();

    /**
     * Оценивает находки. Реализация может вернуть оценку не для каждой находки —
     * в этом случае вызывающий код оставляет базовую серьёзность.
     */
    Map<String, LlmAssessment> assess(List<Finding> findings);
}
