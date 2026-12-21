package kz.kaznitu.sast.api;

import kz.kaznitu.sast.api.dto.AnalyzeRequest;
import kz.kaznitu.sast.core.AnalysisJobRunner;
import kz.kaznitu.sast.core.RunService;
import kz.kaznitu.sast.repo.GitHubRepoFetcher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.ResponseEntity;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/** Юнит-тесты REST-контроллера: локальный путь, GitHub-URL, примеры, ошибки, ограничения. */
class AnalysisControllerTest {

    private RunService runService;
    private AnalysisJobRunner jobRunner;
    private GitHubRepoFetcher fetcher;

    @BeforeEach
    void setUp() {
        runService = mock(RunService.class);
        jobRunner = mock(AnalysisJobRunner.class);
        fetcher = new GitHubRepoFetcher("", 1_000_000, 1_000_000, 100);
        when(runService.createRun(anyString())).thenReturn("run-1");
    }

    private AnalysisController controller(boolean allowLocalPaths) {
        return new AnalysisController(runService, jobRunner, fetcher, allowLocalPaths);
    }

    private AnalyzeRequest request(String path, String url) {
        AnalyzeRequest r = new AnalyzeRequest();
        r.setPath(path);
        r.setUrl(url);
        return r;
    }

    @Test
    @DisplayName("GitHub URL в поле url → 202 и асинхронный анализ репозитория")
    void analyzeRepositoryByUrlField() {
        ResponseEntity<?> res = controller(true).analyze(request(null, "https://github.com/owner/repo"));

        assertEquals(202, res.getStatusCode().value());
        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) res.getBody();
        assertNotNull(body);
        assertEquals("run-1", body.get("runId"));
        assertEquals("QUEUED", body.get("status"));
        assertEquals("/api/runs/run-1/status", body.get("statusUrl"));
        verify(runService).createRun("https://github.com/owner/repo");
        verify(jobRunner).runRepository("run-1", "https://github.com/owner/repo");
        verify(jobRunner, never()).run(anyString(), any(Path.class));
    }

    @Test
    @DisplayName("GitHub URL можно передать прямо в поле path")
    void analyzeRepositoryByPathField() {
        ResponseEntity<?> res = controller(true).analyze(request("https://github.com/owner/repo.git", null));

        assertEquals(202, res.getStatusCode().value());
        verify(jobRunner).runRepository("run-1", "https://github.com/owner/repo");
    }

    @Test
    @DisplayName("URL с веткой и подкаталогом нормализуется перед постановкой в очередь")
    void analyzeRepositoryTreeAndSubdir() {
        ResponseEntity<?> res = controller(true).analyze(
                request(null, "https://github.com/owner/repo/tree/main/src/main/java"));

        assertEquals(202, res.getStatusCode().value());
        verify(jobRunner).runRepository("run-1",
                "https://github.com/owner/repo/tree/main/src/main/java");
    }

    @Test
    @DisplayName("Не-GitHub URL → 400, задача не создаётся")
    void rejectsNonGithubUrl() {
        ResponseEntity<?> res = controller(true).analyze(request(null, "https://gitlab.com/owner/repo"));

        assertEquals(400, res.getStatusCode().value());
        assertTrue(String.valueOf(res.getBody()).contains("github.com"));
        verifyNoInteractions(runService, jobRunner);
    }

    @Test
    @DisplayName("Некорректная GitHub-ссылка → 400")
    void rejectsMalformedGithubUrl() {
        ResponseEntity<?> res = controller(true).analyze(request(null, "https://github.com/onlyowner"));
        assertEquals(400, res.getStatusCode().value());
        verifyNoInteractions(runService, jobRunner);
    }

    @Test
    @DisplayName("Пустой запрос → 400")
    void rejectsEmptyRequest() {
        assertEquals(400, controller(true).analyze(null).getStatusCode().value());
        assertEquals(400, controller(true).analyze(request(null, null)).getStatusCode().value());
        assertEquals(400, controller(true).analyze(request("  ", "")).getStatusCode().value());
        verifyNoInteractions(runService, jobRunner);
    }

    @Test
    @DisplayName("Локальный путь при allow-local-paths=true → 202 и обычный анализ каталога")
    void analyzesLocalPathWhenAllowed(@TempDir Path dir) {
        ResponseEntity<?> res = controller(true).analyze(request(dir.toString(), null));

        assertEquals(202, res.getStatusCode().value());
        verify(runService).createRun(dir.toString());
        verify(jobRunner).run(eq("run-1"), eq(dir));
        verify(jobRunner, never()).runRepository(anyString(), anyString());
    }

    @Test
    @DisplayName("Локальный путь при allow-local-paths=false → 403")
    void blocksLocalPathWhenDisabled(@TempDir Path dir) {
        ResponseEntity<?> res = controller(false).analyze(request(dir.toString(), null));

        assertEquals(403, res.getStatusCode().value());
        assertTrue(String.valueOf(res.getBody()).contains("отключён"));
        verifyNoInteractions(runService, jobRunner);
    }

    @Test
    @DisplayName("Несуществующий путь → 404")
    void missingPathReturns404(@TempDir Path dir) {
        ResponseEntity<?> res = controller(true).analyze(
                request(dir.resolve("does-not-exist").toString(), null));
        assertEquals(404, res.getStatusCode().value());
        verifyNoInteractions(runService, jobRunner);
    }

    @Test
    @DisplayName("Встроенный пример: basic → vulnerable-springboot, advanced → vulnerable-advanced")
    void sampleVariants() {
        controller(true).analyzeSample("basic");
        verify(jobRunner).run(eq("run-1"), eq(Paths.get("samples", "vulnerable-springboot")));

        reset(jobRunner);
        when(runService.createRun(anyString())).thenReturn("run-2");
        ResponseEntity<?> res = controller(true).analyzeSample("advanced");
        assertEquals(202, res.getStatusCode().value());
        verify(jobRunner).run(eq("run-2"), eq(Paths.get("samples", "vulnerable-advanced")));
    }

    @Test
    @DisplayName("health и список прогонов делегируются сервисам")
    void healthAndRuns() {
        assertEquals("UP", controller(true).health().get("status"));
        when(runService.listSummaries()).thenReturn(List.of());
        assertTrue(controller(true).runs().isEmpty());
    }
}
