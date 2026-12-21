package kz.kaznitu.sast.model;

/**
 * Одна находка SAST. Сначала заполняется сканером (rule*, file, line, snippet,
 * baseSeverity), затем обогащается оценкой LLM и итоговым приоритетом.
 */
public class Finding {

    // --- заполняется сканером ---
    private String id;
    private String ruleId;
    private String ruleName;
    private Category category;
    private String cwe;            // например, "CWE-89"
    private Severity baseSeverity; // серьёзность по правилу
    private String file;
    private int line;
    private String snippet;        // строка кода, где сработало правило

    // --- заполняется анализом потоков данных (taint) ---
    private Boolean reachable;         // достижим ли сток из пользовательского ввода; null = правило не отслеживается taint-ом
    private String dataFlow;           // краткое описание потока: источник → сток

    // --- заполняется LLM ---
    private Severity llmSeverity;      // уточнённая серьёзность
    private Integer exploitability;    // 0..100 — насколько реально проэксплуатировать
    private Integer confidence;        // 0..100 — уверенность, что это не ложное срабатывание
    private boolean falsePositive;     // LLM считает находку ложной
    private String rationale;          // обоснование
    private String remediation;        // как исправить

    // --- итог приоритизации ---
    private double priorityScore;      // 0..100
    private int rank;                  // 1 = самый приоритетный

    // --- контекстные поля (не являются частью правила сканера) ---
    private String codeContext;        // окружающие строки кода для промпта LLM (в БД не хранится)
    private Boolean newFinding;        // true/false относительно предыдущего прогона того же проекта; null — не сравнивалось

    public Finding() {
    }

    public Finding(String id, String ruleId, String ruleName, Category category, String cwe,
                   Severity baseSeverity, String file, int line, String snippet) {
        this.id = id;
        this.ruleId = ruleId;
        this.ruleName = ruleName;
        this.category = category;
        this.cwe = cwe;
        this.baseSeverity = baseSeverity;
        this.file = file;
        this.line = line;
        this.snippet = snippet;
        this.llmSeverity = baseSeverity;
    }

    /** Эффективная серьёзность: оценка LLM, если есть, иначе базовая. */
    public Severity effectiveSeverity() {
        return llmSeverity != null ? llmSeverity : baseSeverity;
    }

    // --- getters / setters ---
    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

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

    public Severity getLlmSeverity() { return llmSeverity; }
    public void setLlmSeverity(Severity llmSeverity) { this.llmSeverity = llmSeverity; }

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

    public String getCodeContext() { return codeContext; }
    public void setCodeContext(String codeContext) { this.codeContext = codeContext; }

    public Boolean getNewFinding() { return newFinding; }
    public void setNewFinding(Boolean newFinding) { this.newFinding = newFinding; }
}
