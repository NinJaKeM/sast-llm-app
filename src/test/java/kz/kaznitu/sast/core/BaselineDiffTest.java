package kz.kaznitu.sast.core;

import kz.kaznitu.sast.model.AnalysisReport;
import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.model.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Baseline/diff: при повторном прогоне того же проекта находки сравниваются с предыдущим
 * успешным прогоном и получают флаг «новая» (newFinding).
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.NONE,
        properties = {
                "sast.llm.provider=mock",
                "spring.datasource.url=jdbc:h2:mem:baselinedb;DB_CLOSE_DELAY=-1",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "spring.h2.console.enabled=false"
        })
class BaselineDiffTest {

    @Autowired
    private RunService runService;

    private Finding finding(String ruleId, String file, int line, String snippet) {
        Finding f = new Finding("id", ruleId, "Rule " + ruleId, Category.SECURITY,
                "CWE-89", Severity.HIGH, file, line, snippet);
        f.setPriorityScore(50.0);
        f.setRank(1);
        return f;
    }

    private AnalysisReport report(String project, List<Finding> findings) {
        AnalysisReport r = new AnalysisReport();
        r.setProjectPath(project);
        r.setTotalFindings(findings.size());
        r.setFindings(findings);
        return r;
    }

    private Finding byRule(AnalysisReport report, String ruleId) {
        return report.getFindings().stream()
                .filter(f -> ruleId.equals(f.getRuleId())).findFirst().orElseThrow();
    }

    @Test
    @DisplayName("Первый прогон — без сравнения; повторный помечает старые находки false, новые true")
    void marksNewFindingsRelativeToPreviousRun() {
        String project = "/tmp/project-" + UUID.randomUUID();

        String r1 = runService.createRun(project);
        runService.complete(r1, report(project, List.of(
                finding("SAST-001", "A.java", 10, "stmt.executeQuery(\"SELECT \" + name)"))));
        AnalysisReport saved1 = runService.getReport(r1).orElseThrow();
        assertNull(byRule(saved1, "SAST-001").getNewFinding(),
                "Для первого прогона сравнивать не с чем → флаг null");

        String r2 = runService.createRun(project);
        runService.complete(r2, report(project, List.of(
                finding("SAST-001", "A.java", 14, "stmt.executeQuery(\"SELECT \" + name)"), // та же находка (сдвиг строки)
                finding("SAST-002", "SecurityConfig.java", 5, ".csrf(csrf -> csrf.disable())"))));
        AnalysisReport saved2 = runService.getReport(r2).orElseThrow();

        assertFalse(byRule(saved2, "SAST-001").getNewFinding(),
                "Находка уже была в прошлом прогоне (сравнение по правилу+файлу+сниппету, строка не важна)");
        assertTrue(byRule(saved2, "SAST-002").getNewFinding(),
                "Новое правило в файле → новая находка");
    }

    @Test
    @DisplayName("Другой проект не сравнивается с первым")
    void differentProjectHasNoBaseline() {
        String projectA = "/tmp/project-a-" + UUID.randomUUID();
        String projectB = "/tmp/project-b-" + UUID.randomUUID();

        String ra = runService.createRun(projectA);
        runService.complete(ra, report(projectA, List.of(
                finding("SAST-001", "A.java", 10, "code"))));

        String rb = runService.createRun(projectB);
        runService.complete(rb, report(projectB, List.of(
                finding("SAST-001", "A.java", 10, "code"))));

        AnalysisReport savedB = runService.getReport(rb).orElseThrow();
        assertNull(byRule(savedB, "SAST-001").getNewFinding(),
                "У проекта B нет предыдущего прогона → флаг null");
    }
}
