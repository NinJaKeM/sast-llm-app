package kz.kaznitu.sast.api;

import kz.kaznitu.sast.api.dto.AnalyzeRequest;
import kz.kaznitu.sast.api.dto.RunSummary;
import kz.kaznitu.sast.core.AnalysisJobRunner;
import kz.kaznitu.sast.core.RunService;
import kz.kaznitu.sast.persistence.RunStatus;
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
 *   <li>POST /api/analyze            — поставить в очередь анализ каталога {@code {"path": "..."}};</li>
 *   <li>POST /api/analyze/sample     — анализ встроенного уязвимого примера;</li>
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

    public AnalysisController(RunService runService, AnalysisJobRunner jobRunner) {
        this.runService = runService;
        this.jobRunner = jobRunner;
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "UP", "service", "sast-llm-app");
    }

    @PostMapping("/analyze")
    public ResponseEntity<?> analyze(@RequestBody AnalyzeRequest request) {
        if (request == null || request.getPath() == null || request.getPath().isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "Не указан путь 'path'."));
        }
        Path path = Paths.get(request.getPath());
        if (!Files.exists(path)) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "Путь не найден: " + path));
        }
        if (!Files.isDirectory(path)) {
            return ResponseEntity.badRequest().body(Map.of("error", "Путь не является каталогом: " + path));
        }
        return enqueue(path);
    }

    @PostMapping("/analyze/sample")
    public ResponseEntity<?> analyzeSample() {
        Path sample = Paths.get("samples", "vulnerable-springboot");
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
