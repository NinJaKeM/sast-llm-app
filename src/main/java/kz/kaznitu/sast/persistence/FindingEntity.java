package kz.kaznitu.sast.persistence;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.persistence.*;
import kz.kaznitu.sast.model.Category;
import kz.kaznitu.sast.model.Severity;

/** Находка в БД. Привязана к {@link ScanRun}. */
@Entity
@Table(name = "finding")
public class FindingEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "run_id")
    @JsonIgnore
    private ScanRun run;

    private String ruleId;
    private String ruleName;

    @Enumerated(EnumType.STRING)
    private Category category;

    private String cwe;

    @Enumerated(EnumType.STRING)
    private Severity baseSeverity;

    @Enumerated(EnumType.STRING)
    private Severity llmSeverity;

    private String file;
    private int line;

    @Column(length = 4000)
    private String snippet;

    // анализ потоков данных (taint)
    private Boolean reachable;

    @Column(length = 1000)
    private String dataFlow;

    private Integer exploitability;
    private Integer confidence;
    private boolean falsePositive;

    @Column(length = 4000)
    private String rationale;

    @Column(length = 4000)
    private String remediation;

    private double priorityScore;

    // "rank" — зарезервированное слово в ряде СУБД, поэтому храним в колонке finding_rank
    @Column(name = "finding_rank")
    private int rank;

    /** Новая ли находка относительно предыдущего прогона (null — сравнивать было не с чем). */
    private Boolean newFinding;

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public ScanRun getRun() { return run; }
    public void setRun(ScanRun run) { this.run = run; }

    public String getRuleId() { return ruleId; }
    public void setRuleId(String ruleId) { this.ruleId = ruleId; }

    public String getRuleName() { return ruleName; }
    public void setRuleName(String ruleName) { this.ruleName = ruleName; }

    public Category getCategory() { return category; }
    public void setCategory(Category category) { this.category = category; }

    public String getCwe() { return cwe; }
    public void setCwe(String cwe) { this.cwe = cwe; }

    public Severity getBaseSeverity() { return baseSeverity; }
    public void setBaseSeverity(Severity baseSeverity) { this.baseSeverity = baseSeverity; }

    public Severity getLlmSeverity() { return llmSeverity; }
    public void setLlmSeverity(Severity llmSeverity) { this.llmSeverity = llmSeverity; }

    public String getFile() { return file; }
    public void setFile(String file) { this.file = file; }

    public int getLine() { return line; }
    public void setLine(int line) { this.line = line; }

    public String getSnippet() { return snippet; }
    public void setSnippet(String snippet) { this.snippet = snippet; }

    public Boolean getReachable() { return reachable; }
    public void setReachable(Boolean reachable) { this.reachable = reachable; }

    public String getDataFlow() { return dataFlow; }
    public void setDataFlow(String dataFlow) { this.dataFlow = dataFlow; }

    public Integer getExploitability() { return exploitability; }
    public void setExploitability(Integer exploitability) { this.exploitability = exploitability; }

    public Integer getConfidence() { return confidence; }
    public void setConfidence(Integer confidence) { this.confidence = confidence; }

    public boolean isFalsePositive() { return falsePositive; }
    public void setFalsePositive(boolean falsePositive) { this.falsePositive = falsePositive; }

    public String getRationale() { return rationale; }
    public void setRationale(String rationale) { this.rationale = rationale; }

    public String getRemediation() { return remediation; }
    public void setRemediation(String remediation) { this.remediation = remediation; }

    public double getPriorityScore() { return priorityScore; }
    public void setPriorityScore(double priorityScore) { this.priorityScore = priorityScore; }

    public int getRank() { return rank; }
    public void setRank(int rank) { this.rank = rank; }

    public Boolean getNewFinding() { return newFinding; }
    public void setNewFinding(Boolean newFinding) { this.newFinding = newFinding; }
}
