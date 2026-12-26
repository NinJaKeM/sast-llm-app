package kz.kaznitu.sast.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import kz.kaznitu.sast.core.AnalysisService;
import kz.kaznitu.sast.model.AnalysisReport;
import kz.kaznitu.sast.model.Finding;
import kz.kaznitu.sast.repo.GitHubRepoFetcher;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

/**
 * Режим «security gate» для CI/контейнера (профиль {@code cli}, веб-сервер выключен).
 *
 * Один раз сканирует указанный каталог или GitHub-репозиторий, печатает отчёт и
 * завершается с кодом:
 * <ul>
 *   <li>0 — находок с приоритетом ≥ порога нет (ворота пройдены);</li>
 *   <li>1 — есть находки выше порога (сборку нужно завалить);</li>
 *   <li>2 — ошибка аргументов/пути/загрузки репозитория.</li>
 * </ul>
 *
 * Запуск:
 * {@code java -jar app.jar --spring.profiles.active=cli --path=/scan --sast.gate.max-score=70}
 * или
 * {@code java -jar app.jar --spring.profiles.active=cli --repo=https://github.com/owner/repo}
 */
@Component
@Profile("cli")
public class GateRunner implements ApplicationRunner {

    private final AnalysisService analysisService;
    private final ConfigurableApplicationContext ctx;
    private final ObjectMapper mapper;
    private final SarifWriter sarifWriter;
    private final GitHubRepoFetcher repoFetcher;

    @Value("${sast.gate.max-score:70}")
    private double maxScore;

    @Value("${sast.gate.report:}")
    private String reportFile;

    @Value("${sast.gate.sarif:}")
    private String sarifFile;

    @Value("${sast.gate.uri-prefix:}")
    private String uriPrefix;

    public GateRunner(AnalysisService analysisService, ConfigurableApplicationContext ctx,
                      ObjectMapper mapper, SarifWriter sarifWriter, GitHubRepoFetcher repoFetcher) {
        this.analysisService = analysisService;
        this.ctx = ctx;
        this.mapper = mapper;
        this.sarifWriter = sarifWriter;
        this.repoFetcher = repoFetcher;
    }

    @Override
    public void run(ApplicationArguments args) throws Exception {
        int code = runGate(args);
        exit(code);
    }

    private int runGate(ApplicationArguments args) throws Exception {
        String repoUrl = firstOption(args, "repo");
        if (isBlank(repoUrl)) {
            repoUrl = System.getenv("SAST_GATE_REPO");
        }
        String path = firstOption(args, "path");
        if (isBlank(path) && isBlank(repoUrl)) {
            path = System.getenv("SAST_GATE_PATH");
        }
        boolean repoMode = !isBlank(repoUrl);
        if (!repoMode && isBlank(path)) {
            System.err.println("No path or repository specified. Example: --path=/scan "
                    + "or --repo=https://github.com/owner/repo");
            return 2;
        }

        Path tempDir = null;
        try {
            Path target;
            String display;
            if (repoMode) {
                try {
                    GitHubRepoFetcher.RepoRef ref = repoFetcher.parse(repoUrl);
                    tempDir = Files.createTempDirectory("sast-gate-repo-");
                    target = repoFetcher.fetch(ref.canonicalUrl(), tempDir);
                    display = ref.canonicalUrl();
                } catch (IllegalArgumentException | IOException e) {
                    System.err.println("Failed to download repository: " + e.getMessage());
                    return 2;
                }
            } else {
                target = Paths.get(path);
                if (!Files.isDirectory(target)) {
                    System.err.println("Path not found or is not a directory: " + target.toAbsolutePath());
                    return 2;
                }
                display = target.toString();
            }

            AnalysisReport report = analysisService.analyze(target);
            report.setProjectPath(display);
            printReport(report);

            if (reportFile != null && !reportFile.isBlank()) {
                mapper.writerWithDefaultPrettyPrinter().writeValue(new File(reportFile), report);
                System.out.println("JSON report: " + reportFile);
            }
            // SARIF is written BEFORE computing the exit code so the file exists even when the gate fails.
            if (sarifFile != null && !sarifFile.isBlank()) {
                sarifWriter.write(report, uriPrefix, sarifFile);
                System.out.println("SARIF report: " + sarifFile);
            }

            long violations = report.getFindings().stream()
                    .filter(f -> !f.isFalsePositive())
                    .filter(f -> f.getPriorityScore() >= maxScore)
                    .count();

            System.out.println();
            if (violations > 0) {
                System.out.printf("SAST GATE: FAILED - %d findings with priority >= %.0f%n", violations, maxScore);
                return 1;
            } else {
                System.out.printf("SAST GATE: PASSED - no findings with priority >= %.0f%n", maxScore);
                return 0;
            }
        } finally {
            repoFetcher.deleteRecursively(tempDir);
        }
    }

    private void printReport(AnalysisReport report) {
        System.out.println("====================================================================");
        System.out.println(" SAST-LLM - security gate");
        System.out.println("====================================================================");
        System.out.printf(" Path:        %s%n", report.getProjectPath());
        System.out.printf(" Files:       %d%n", report.getScannedFiles());
        System.out.printf(" LLM:         %s / %s%n", report.getLlmProvider(), report.getLlmModel());
        System.out.printf(" Findings:    %d   by severity: %s%n", report.getTotalFindings(), report.getBySeverity());
        System.out.printf(" Gate threshold: priorityScore >= %.0f%n", maxScore);
        System.out.println("--------------------------------------------------------------------");
        System.out.printf(" %-4s %-9s %-6s %-9s %-28s %s%n", "#", "SEV", "SCORE", "REACH", "RULE", "FILE:LINE");
        List<Finding> findings = report.getFindings();
        int limit = Math.min(findings.size(), 25);
        for (int i = 0; i < limit; i++) {
            Finding f = findings.get(i);
            String reach = f.getReachable() == null ? "-" : (f.getReachable() ? "yes" : "no");
            String rule = f.getRuleId() + " " + truncate(f.getRuleName(), 20);
            System.out.printf(" %-4d %-9s %-6.1f %-9s %-28s %s:%d%n",
                    f.getRank(), f.effectiveSeverity(), f.getPriorityScore(), reach,
                    truncate(rule, 28), f.getFile(), f.getLine());
        }
        if (findings.size() > limit) {
            System.out.printf(" ... %d more findings%n", findings.size() - limit);
        }
        System.out.println("--------------------------------------------------------------------");
    }

    private static String firstOption(ApplicationArguments args, String name) {
        List<String> values = args.getOptionValues(name);
        return (values == null || values.isEmpty()) ? null : values.get(0);
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() > max ? s.substring(0, max - 1) + "…" : s;
    }

    private void exit(int code) {
        System.exit(SpringApplication.exit(ctx, () -> code));
    }
}
