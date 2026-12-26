package kz.kaznitu.sast.api;

import kz.kaznitu.sast.api.dto.ProjectSummary;
import kz.kaznitu.sast.core.RunService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * SonarQube-style project portfolio and quality-gate endpoints.
 */
@RestController
@RequestMapping("/api")
public class ProjectController {

    private final RunService runService;
    private final double threshold;

    public ProjectController(RunService runService,
                             @Value("${sast.gate.max-score:70}") double threshold) {
        this.runService = runService;
        this.threshold = threshold;
    }

    /** Projects: latest analysis per project with metrics, ratings and gate status. */
    @GetMapping("/projects")
    public List<ProjectSummary> projects() {
        return runService.listProjects(threshold);
    }

    /** Quality gate configuration and per-project status. */
    @GetMapping("/quality-gate")
    public Map<String, Object> qualityGate() {
        List<ProjectSummary> projects = runService.listProjects(threshold);
        List<Map<String, Object>> rows = new ArrayList<>();
        for (ProjectSummary p : projects) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("projectKey", p.key());
            row.put("name", p.name());
            row.put("status", p.qualityGateStatus());
            row.put("blockingFindings", p.blockingFindings());
            row.put("threshold", p.threshold());
            row.put("lastRunId", p.lastRunId());
            row.put("lastAnalysisAt", p.lastAnalysisAt());
            rows.add(row);
        }
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("threshold", threshold);
        res.put("condition", "Any non-false-positive issue with priority score >= threshold fails the gate");
        res.put("projects", rows);
        return res;
    }
}
