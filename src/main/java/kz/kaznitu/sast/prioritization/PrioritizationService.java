package kz.kaznitu.sast.prioritization;

import kz.kaznitu.sast.model.Finding;
import org.springframework.stereotype.Service;

import java.util.Comparator;
import java.util.List;

/**
 * Движок приоритизации. Считает единый балл риска 0..100 из трёх составляющих:
 * серьёзности (с учётом оценки LLM), эксплуатируемости и уверенности,
 * затем сортирует находки по убыванию и проставляет ранги.
 */
@Service
public class PrioritizationService {

    // Веса составляющих (в сумме = 1.0)
    private static final double W_SEVERITY = 0.45;
    private static final double W_EXPLOIT = 0.35;
    private static final double W_CONFIDENCE = 0.20;

    // Множитель для находок, помеченных LLM как ложные
    private static final double FALSE_POSITIVE_FACTOR = 0.1;

    // Корректировка по анализу потоков данных (taint)
    private static final double REACHABLE_FACTOR = 1.2;       // сток достижим из пользовательского ввода
    private static final double NOT_REACHABLE_FACTOR = 0.5;   // в сток попадают только константы

    public List<Finding> prioritize(List<Finding> findings) {
        for (Finding f : findings) {
            f.setPriorityScore(score(f));
        }
        findings.sort(Comparator.comparingDouble(Finding::getPriorityScore).reversed());
        for (int i = 0; i < findings.size(); i++) {
            findings.get(i).setRank(i + 1);
        }
        return findings;
    }

    private double score(Finding f) {
        double sevNorm = f.effectiveSeverity().weight() / 5.0;
        double exploitNorm = (f.getExploitability() != null ? f.getExploitability() : 50) / 100.0;
        double confNorm = (f.getConfidence() != null ? f.getConfidence() : 50) / 100.0;

        double raw = W_SEVERITY * sevNorm + W_EXPLOIT * exploitNorm + W_CONFIDENCE * confNorm;
        double score = raw * 100.0;

        // Анализ потоков данных: достижимый сток поднимаем, недостижимый — понижаем.
        if (Boolean.TRUE.equals(f.getReachable())) {
            score *= REACHABLE_FACTOR;
        } else if (Boolean.FALSE.equals(f.getReachable())) {
            score *= NOT_REACHABLE_FACTOR;
        }

        if (f.isFalsePositive()) {
            score *= FALSE_POSITIVE_FACTOR;
        }
        score = Math.min(100.0, score);
        return Math.round(score * 10.0) / 10.0;
    }
}
