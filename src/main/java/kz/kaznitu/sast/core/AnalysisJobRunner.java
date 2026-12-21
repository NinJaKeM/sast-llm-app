package kz.kaznitu.sast.core;

import kz.kaznitu.sast.model.AnalysisReport;
import kz.kaznitu.sast.repo.GitHubRepoFetcher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Асинхронный исполнитель задач анализа. Вызывается контроллером после создания
 * прогона; сам анализ (сканирование + LLM) идёт в отдельном потоке, чтобы HTTP-запрос
 * не блокировался на время обращений к модели.
 */
@Component
public class AnalysisJobRunner {

    private static final Logger log = LoggerFactory.getLogger(AnalysisJobRunner.class);

    private final AnalysisService analysisService;
    private final RunService runService;
    private final GitHubRepoFetcher repoFetcher;

    public AnalysisJobRunner(AnalysisService analysisService, RunService runService,
                             GitHubRepoFetcher repoFetcher) {
        this.analysisService = analysisService;
        this.runService = runService;
        this.repoFetcher = repoFetcher;
    }

    /** Анализ локального каталога. */
    @Async
    public void run(String runId, Path projectPath) {
        try {
            runService.markRunning(runId);
            AnalysisReport report = analysisService.analyze(projectPath);
            runService.complete(runId, report);
            log.info("Прогон {} завершён: {} находок", runId, report.getTotalFindings());
        } catch (Exception e) {
            log.error("Прогон {} завершился ошибкой: {}", runId, e.getMessage(), e);
            runService.fail(runId, e.getMessage());
        }
    }

    /**
     * Анализ GitHub-репозитория: архив скачивается во временный каталог, сканируется
     * и удаляется после завершения прогона. В отчёте источником указывается URL.
     */
    @Async
    public void runRepository(String runId, String repoUrl) {
        Path workDir = null;
        try {
            runService.markRunning(runId);
            workDir = Files.createTempDirectory("sast-repo-");
            Path projectRoot = repoFetcher.fetch(repoUrl, workDir);
            AnalysisReport report = analysisService.analyze(projectRoot);
            report.setProjectPath(repoUrl);
            runService.complete(runId, report);
            log.info("Прогон {} (репозиторий {}) завершён: {} находок",
                    runId, repoUrl, report.getTotalFindings());
        } catch (Exception e) {
            log.error("Прогон {} (репозиторий {}) завершился ошибкой: {}",
                    runId, repoUrl, e.getMessage(), e);
            runService.fail(runId, e.getMessage());
        } finally {
            repoFetcher.deleteRecursively(workDir);
        }
    }
}
