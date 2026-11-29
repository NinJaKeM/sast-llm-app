package kz.kaznitu.sast.persistence;

import jakarta.persistence.*;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Одна задача/прогон анализа проекта и её результат. */
@Entity
@Table(name = "scan_run")
public class ScanRun {

    @Id
    private String id;

    @Column(length = 2000)
    private String projectPath;

    private Instant startedAt;
    private Instant finishedAt;

    @Enumerated(EnumType.STRING)
    private RunStatus status;

    private int scannedFiles;
    private String llmProvider;
    private String llmModel;
    private int totalFindings;

    @Column(length = 2000)
    private String error;

    @OneToMany(mappedBy = "run", cascade = CascadeType.ALL, orphanRemoval = true, fetch = FetchType.LAZY)
    @OrderBy("rank ASC")
    private List<FindingEntity> findings = new ArrayList<>();

    public void addFinding(FindingEntity f) {
        f.setRun(this);
        findings.add(f);
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getProjectPath() { return projectPath; }
    public void setProjectPath(String projectPath) { this.projectPath = projectPath; }

    public Instant getStartedAt() { return startedAt; }
    public void setStartedAt(Instant startedAt) { this.startedAt = startedAt; }

    public Instant getFinishedAt() { return finishedAt; }
    public void setFinishedAt(Instant finishedAt) { this.finishedAt = finishedAt; }

    public RunStatus getStatus() { return status; }
    public void setStatus(RunStatus status) { this.status = status; }

    public int getScannedFiles() { return scannedFiles; }
    public void setScannedFiles(int scannedFiles) { this.scannedFiles = scannedFiles; }

    public String getLlmProvider() { return llmProvider; }
    public void setLlmProvider(String llmProvider) { this.llmProvider = llmProvider; }

    public String getLlmModel() { return llmModel; }
    public void setLlmModel(String llmModel) { this.llmModel = llmModel; }

    public int getTotalFindings() { return totalFindings; }
    public void setTotalFindings(int totalFindings) { this.totalFindings = totalFindings; }

    public String getError() { return error; }
    public void setError(String error) { this.error = error; }

    public List<FindingEntity> getFindings() { return findings; }
    public void setFindings(List<FindingEntity> findings) { this.findings = findings; }
}
