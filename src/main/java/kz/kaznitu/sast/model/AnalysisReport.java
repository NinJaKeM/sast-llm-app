package kz.kaznitu.sast.model;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/** Итоговый отчёт анализа проекта. */
public class AnalysisReport {

    private String projectPath;
    private Instant startedAt;
    private Instant finishedAt;
    private int scannedFiles;
    private String llmProvider;     // anthropic | mock
    private String llmModel;
    private int totalFindings;
    private Map<String, Long> bySeverity;   // CRITICAL -> n, ...
    private Map<String, Long> byCategory;   // SECURITY -> n, TECH_DEBT -> n
    private List<Finding> findings;         // отсортированы по убыванию приоритета

    public String getProjectPath() { return projectPath; }
    public void setProjectPath(String projectPath) { this.projectPath = projectPath; }

    public Instant getStartedAt() { return startedAt; }
    public void setStartedAt(Instant startedAt) { this.startedAt = startedAt; }

    public Instant getFinishedAt() { return finishedAt; }
    public void setFinishedAt(Instant finishedAt) { this.finishedAt = finishedAt; }

    public int getScannedFiles() { return scannedFiles; }
    public void setScannedFiles(int scannedFiles) { this.scannedFiles = scannedFiles; }

    public String getLlmProvider() { return llmProvider; }
    public void setLlmProvider(String llmProvider) { this.llmProvider = llmProvider; }

    public String getLlmModel() { return llmModel; }
    public void setLlmModel(String llmModel) { this.llmModel = llmModel; }

    public int getTotalFindings() { return totalFindings; }
    public void setTotalFindings(int totalFindings) { this.totalFindings = totalFindings; }

    public Map<String, Long> getBySeverity() { return bySeverity; }
    public void setBySeverity(Map<String, Long> bySeverity) { this.bySeverity = bySeverity; }

    public Map<String, Long> getByCategory() { return byCategory; }
    public void setByCategory(Map<String, Long> byCategory) { this.byCategory = byCategory; }

    public List<Finding> getFindings() { return findings; }
    public void setFindings(List<Finding> findings) { this.findings = findings; }
}
