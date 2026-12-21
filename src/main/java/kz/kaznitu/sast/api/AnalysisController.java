package kz.kaznitu.sast.api;

import kz.kaznitu.sast.api.dto.AnalyzeRequest;
import kz.kaznitu.sast.api.dto.RunSummary;
import kz.kaznitu.sast.core.AnalysisJobRunner;
import kz.kaznitu.sast.core.RunService;
import kz.kaznitu.sast.persistence.RunStatus;
import kz.kaznitu.sast.repo.GitHubRepoFetcher;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

/**
 * REST API системы анализа (модель асинхронных задач).
 *
 * <ul>
 *   <li>GET  /api/health             — проверка живости;</li>
 *   <li>POST /api/analyze            — поставить в очередь анализ каталога {@code {"path": "..."}}
 *       или GitHub-репозитория {@code {"url": "https://github.com/owner/repo"}};</li>
 *   <li>POST /api/analyze/sample     — анализ встроенного уязвимого примера
 *       ({@code ?variant=advanced} — расширенный пример);</li>
 *   <li>GET  /api/runs               — список прогонов;</li>
 *   <li>GET  /api/runs/{id}          — полный отчёт прогона;</li>
 *   <li>GET  /api/runs/{id}/status   — статус прогона (для опроса).</li>
 * </ul>
 */
@RestController
@RequestMapping("/api")
public class AnalysisController {

    private final RunService runService;
    private final AnalysisJobRunner jobRunner;
    private final GitHubRepoFetcher repoFetcher;
    private final boolean allowLocalPaths;

    public AnalysisController(RunService runService, AnalysisJobRunner jobRunner,
                              GitHubRepoFetcher repoFetcher,
                              @Value("${sast.scan.allow-local-paths:true}") boolean allowLocalPaths) {
        this.runService = runService;
        this.jobRunner = jobRunner;
        this.repoFetcher = repoFetcher;
        this.allowLocalPaths = allowLocalPaths;
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "UP", "service", "sast-llm-app");
    }

    @PostMapping("/analyze")
    public ResponseEntity<?> analyze(@RequestBody AnalyzeRequest request) {
        if (request == null) {
            return ResponseEntity.badRequest().body(Map.of("error", "Пустое тело запроса."));
        }
        String rawPath = request.getPath() == null ? "" : request.getPath().trim();
        String rawUrl = request.getUrl() == null ? "" : request.getUrl().trim();

        // URL можно передать в поле url или прямо в path.
        String repoUrl = !rawUrl.isEmpty() ? rawUrl
                : (GitHubRepoFetcher.looksLikeRepoUrl(rawPath) ? rawPath : null);
        if (repoUrl != null) {
            GitHubRepoFetcher.RepoRef ref;
            try {
                ref = repoFetcher.parse(repoUrl);
            } catch (IllegalArgumentException e) {
                return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
            }
            return enqueueRepository(ref.canonicalUrl());
        }

        if (rawPath.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of(
                    "error", "Укажите 'path' (каталог на диске) или 'url' (ссылка на GitHub-репозиторий)."));
        }
        if (!allowLocalPaths) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of(
                    "error", "Анализ локальных путей отключён (SAST_ALLOW_LOCAL_PATHS=false); "
                            + "используйте 'url' с GitHub-репозиторием."));
        }
        Path path = Paths.get(rawPath);
        if (!Files.exists(path)) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "Путь не найден: " + path));
        }
        if (!Files.isDirectory(path)) {
            return ResponseEntity.badRequest().body(Map.of("error", "Путь не является каталогом: " + path));
        }
        return enqueue(path);
    }

    @PostMapping("/analyze/sample")
    public ResponseEntity<?> analyzeSample(@RequestParam(required = false, defaultValue = "basic") String variant) {
        String dir = "advanced".equalsIgnoreCase(variant) ? "vulnerable-advanced" : "vulnerable-springboot";
        Path sample = Paths.get("samples", dir);
        if (!Files.exists(sample)) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of(
                    "error", "Встроенный пример не найден: " + sample.toAbsolutePath()
                            + ". Запускайте приложение из каталога проекта sast-llm-app."));
        }
        return enqueue(sample);
    }

    private ResponseEntity<?> enqueue(Path path) {
        String runId = runService.createRun(path.toString());
        jobRunner.run(runId, path);
        return accepted(runId);
    }

    private ResponseEntity<?> enqueueRepository(String repoUrl) {
        String runId = runService.createRun(repoUrl);
        jobRunner.runRepository(runId, repoUrl);
        return accepted(runId);
    }

    private ResponseEntity<?> accepted(String runId) {
        return ResponseEntity.accepted().body(Map.of(
                "runId", runId,
                "status", RunStatus.QUEUED.name(),
                "statusUrl", "/api/runs/" + runId + "/status",
                "reportUrl", "/api/runs/" + runId));
    }

    @GetMapping("/runs")
    public List<RunSummary> runs() {
        return runService.listSummaries();
    }

    @GetMapping("/runs/{id}")
    public ResponseEntity<?> run(@PathVariable String id) {
        return runService.getReport(id)
                .<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(Map.of("error", "Прогон не найден: " + id)));
    }

    @GetMapping("/runs/{id}/status")
    public ResponseEntity<?> status(@PathVariable String id) {
        return runService.statusOf(id)
                .<ResponseEntity<?>>map(s -> ResponseEntity.ok(Map.of("runId", id, "status", s.name())))
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(Map.of("error", "Прогон не найден: " + id)));
    }
}
