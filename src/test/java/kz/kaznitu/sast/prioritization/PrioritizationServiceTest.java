package kz.kaznitu.sast.prioritization;

import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.model.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Проверяет формулу единого балла риска и влияние анализа потоков данных (taint)
 * и отметки «ложное срабатывание» на приоритизацию.
 */
class PrioritizationServiceTest {

    private final PrioritizationService service = new PrioritizationService();

    private Finding finding(Severity sev, int exploit, int conf) {
        Finding f = new Finding("f1", "SAST-001", "SQLi", Category.SECURITY,
                "CWE-89", sev, "A.java", 10, "code");
        f.setExploitability(exploit);
        f.setConfidence(conf);
        return f;
    }

    @Test
    @DisplayName("Базовый балл = 0.45·серьёзность + 0.35·эксплуатируемость + 0.20·уверенность")
    void baseScoreFormula() {
        // HIGH(4/5=0.8), exploit 60, conf 50 -> (0.45*0.8 + 0.35*0.6 + 0.20*0.5)*100 = 67.0
        Finding f = finding(Severity.HIGH, 60, 50);
        service.prioritize(new ArrayList<>(List.of(f)));
        assertEquals(67.0, f.getPriorityScore(), 0.01);
        assertEquals(1, f.getRank());
    }

    @Test
    @DisplayName("Достижимый сток (taint) повышает балл в 1.2 раза")
    void reachableBoostsScore() {
        Finding f = finding(Severity.HIGH, 60, 50);
        f.setReachable(Boolean.TRUE);
        service.prioritize(new ArrayList<>(List.of(f)));
        assertEquals(80.4, f.getPriorityScore(), 0.01);
    }

    @Test
    @DisplayName("Недостижимый сток понижает балл в 2 раза")
    void notReachableLowersScore() {
        Finding f = finding(Severity.HIGH, 60, 50);
        f.setReachable(Boolean.FALSE);
        service.prioritize(new ArrayList<>(List.of(f)));
        assertEquals(33.5, f.getPriorityScore(), 0.01);
    }

    @Test
    @DisplayName("Ложное срабатывание почти обнуляет балл (×0.1)")
    void falsePositiveCollapsesScore() {
        Finding f = finding(Severity.HIGH, 60, 50);
        f.setFalsePositive(true);
        service.prioritize(new ArrayList<>(List.of(f)));
        assertEquals(6.7, f.getPriorityScore(), 0.01);
    }

    @Test
    @DisplayName("Балл ограничен сверху значением 100")
    void scoreCappedAt100() {
        Finding f = finding(Severity.CRITICAL, 100, 100);
        f.setReachable(Boolean.TRUE); // 100*1.2=120 -> отсекается до 100
        service.prioritize(new ArrayList<>(List.of(f)));
        assertEquals(100.0, f.getPriorityScore(), 0.01);
    }

    @Test
    @DisplayName("Находки сортируются по убыванию балла, ранги проставляются с 1")
    void sortsAndRanks() {
        Finding low = finding(Severity.LOW, 20, 50);
        low.setId("low");
        Finding high = finding(Severity.CRITICAL, 90, 80);
        high.setId("high");
        List<Finding> list = new ArrayList<>(List.of(low, high));
        service.prioritize(list);
        assertSame(high, list.get(0));
        assertEquals(1, high.getRank());
        assertEquals(2, low.getRank());
        assertTrue(high.getPriorityScore() > low.getPriorityScore());
    }
}
