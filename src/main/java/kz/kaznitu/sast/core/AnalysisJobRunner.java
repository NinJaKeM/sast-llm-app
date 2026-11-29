package kz.kaznitu.sast.core;

import kz.kaznitu.sast.model.AnalysisReport;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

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

    public AnalysisJobRunner(AnalysisService analysisService, RunService runService) {
        this.analysisService = analysisService;
        this.runService = runService;
    }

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
}
