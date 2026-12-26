package kz.kaznitu.sast.api;

import kz.kaznitu.sast.api.dto.ProjectSummary;
import kz.kaznitu.sast.core.RunService;
import kz.kaznitu.sast.model.AnalysisReport;
import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.model.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * SonarQube-style project portfolio: aggregated metrics, ratings and quality gate
 * built from the stored runs of each project.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.NONE,
        properties = {
                "sast.llm.provider=mock",
                "spring.datasource.url=jdbc:h2:mem:projectsummarydb;DB_CLOSE_DELAY=-1",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "spring.h2.console.enabled=false"
        })
class ProjectSummaryTest {

    @Autowired
    private RunService runService;

    @Autowired
    private ProjectController controller;

    private Finding finding(String id, String ruleId, Category category, String cwe,
                            Severity severity, String file, int line, String snippet, double score) {
        Finding f = new Finding(id, ruleId, "Rule " + ruleId, category, cwe, severity, file, line, snippet);
        f.setPriorityScore(score);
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

    private ProjectSummary find(List<ProjectSummary> projects, String path) {
        return projects.stream().filter(p -> path.equals(p.projectPath())).findFirst().orElseThrow();
    }

    @Test
    @DisplayName("Project metrics: vulnerabilities/code smells, debt, ratings, new findings, FAILED gate")
    void aggregatesMetricsAndGate() {
        String project = "/tmp/demo-service-" + UUID.randomUUID();

        String first = runService.createRun(project);
        runService.complete(first, report(project, List.of(
                finding("a", "SAST-006", Category.SECURITY, "CWE-78", Severity.CRITICAL,
                        "UserController.java", 81, "Runtime.getRuntime().exec(cmd)", 85.0),
                finding("b", "SAST-102", Category.TECH_DEBT, null, Severity.LOW,
                        "SecurityConfig.java", 31, "System.out.println(x)", 38.3),
                finding("c", "SAST-101", Category.TECH_DEBT, null, Severity.MEDIUM,
                        "SecurityConfig.java", 32, "catch (Exception e) {}", 55.8))));

        String second = runService.createRun(project);
        runService.complete(second, report(project, List.of(
                finding("a", "SAST-006", Category.SECURITY, "CWE-78", Severity.CRITICAL,
                        "UserController.java", 81, "Runtime.getRuntime().exec(cmd)", 85.0),
                finding("b", "SAST-102", Category.TECH_DEBT, null, Severity.LOW,
                        "SecurityConfig.java", 31, "System.out.println(x)", 38.3),
                finding("c", "SAST-101", Category.TECH_DEBT, null, Severity.MEDIUM,
                        "SecurityConfig.java", 32, "catch (Exception e) {}", 55.8),
                finding("d", "SAST-001", Category.SECURITY, "CWE-89", Severity.HIGH,
                        "UserRepository.java", 20, "executeQuery(\"SELECT \" + name)", 75.0))));

        List<ProjectSummary> projects = runService.listProjects(70.0);
        ProjectSummary s = find(projects, project);

        assertEquals(project.substring(project.lastIndexOf('/') + 1), s.name());
        assertNotNull(s.key());
        assertEquals(second, s.lastRunId());
        assertEquals(4, s.totalFindings());
        assertEquals(2, s.vulnerabilities());
        assertEquals(2, s.codeSmells());
        assertEquals(20, s.debtMinutes(), "LOW 5min + MEDIUM 15min for technical debt");
        assertEquals(1, s.newFindings(), "Only SAST-001 is new relative to the previous run");
        assertEquals(2, s.blockingFindings(), "CRITICAL 85 + new HIGH 75 are >= 70");
        assertEquals("FAILED", s.qualityGateStatus());
        assertEquals("E", s.securityRating(), "CRITICAL vulnerability -> E");
        assertEquals("C", s.maintainabilityRating(), "MEDIUM code smell -> C");
        assertEquals(70.0, s.threshold());
        assertEquals(4L, s.bySeverity().get("CRITICAL") + s.bySeverity().get("HIGH")
                + s.bySeverity().get("MEDIUM") + s.bySeverity().get("LOW"));
        assertEquals(2L, s.byCategory().get("SECURITY"));
        assertEquals(2L, s.byCategory().get("TECH_DEBT"));
    }

    @Test
    @DisplayName("Clean project: gate PASSED, ratings A, zero debt; quality-gate endpoint lists it")
    void cleanProjectPassesGate() {
        String uuid = UUID.randomUUID().toString();
        String project = "https://github.com/acme/clean-repo-" + uuid;
        String run = runService.createRun(project);
        runService.complete(run, report(project, List.of()));

        ProjectSummary s = find(runService.listProjects(70.0), project);
        assertEquals("acme/clean-repo-" + uuid, s.name());
        assertEquals("PASSED", s.qualityGateStatus());
        assertEquals(0, s.blockingFindings());
        assertEquals(0, s.debtMinutes());
        assertEquals("A", s.securityRating());
        assertEquals("A", s.maintainabilityRating());
        assertEquals(0, s.newFindings());

        Map<String, Object> gate = controller.qualityGate();
        assertEquals(70.0, gate.get("threshold"));
        assertTrue(String.valueOf(gate.get("condition")).contains("threshold"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) gate.get("projects");
        Map<String, Object> row = rows.stream()
                .filter(r -> s.key().equals(r.get("projectKey"))).findFirst().orElseThrow();
        assertEquals("PASSED", row.get("status"));
        assertEquals(0, row.get("blockingFindings"));

        List<ProjectSummary> viaController = controller.projects();
        assertTrue(viaController.stream().anyMatch(p -> project.equals(p.projectPath())));
    }
}
