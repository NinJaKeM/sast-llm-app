package kz.kaznitu.sast.llm;

import kz.kaznitu.sast.model.Severity;

/**
 * Оценка одной находки, полученная от LLM.
 *
 * @param findingId      идентификатор находки
 * @param severity       уточнённая серьёзность
 * @param exploitability 0..100 — реалистичность эксплуатации
 * @param confidence     0..100 — уверенность, что это не ложное срабатывание
 * @param falsePositive  LLM считает находку ложной
 * @param rationale      краткое обоснование
 * @param remediation    рекомендация по исправлению
 */
public record LlmAssessment(
        String findingId,
        Severity severity,
        int exploitability,
        int confidence,
        boolean falsePositive,
        String rationale,
        String remediation
) {
}
