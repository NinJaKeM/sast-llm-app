package kz.kaznitu.sast.repo;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Проверяет разбор GitHub-ссылок, безопасную распаковку zip-архива и загрузку
 * через локальный HTTP-сервер (без обращения к настоящему GitHub).
 */
class GitHubRepoFetcherTest {

    private GitHubRepoFetcher fetcher() {
        return new GitHubRepoFetcher("", 10_000_000, 20_000_000, 1000,
                "http://127.0.0.1:1", "http://127.0.0.1:1");
    }

    @Test
    @DisplayName("parse разбирает основные формы ссылок на GitHub-репозиторий")
    void parseValidUrls() {
        GitHubRepoFetcher f = fetcher();

        GitHubRepoFetcher.RepoRef r1 = f.parse("https://github.com/spring-projects/spring-boot");
        assertEquals("spring-projects", r1.owner());
        assertEquals("spring-boot", r1.repo());
        assertNull(r1.ref());
        assertNull(r1.subdir());
        assertEquals("https://github.com/spring-projects/spring-boot", r1.canonicalUrl());
        assertEquals("spring-projects/spring-boot", r1.fullName());

        assertEquals("repo", f.parse("https://github.com/owner/repo.git/").repo());
        assertEquals("repo", f.parse("https://www.github.com/owner/repo").repo());
        assertEquals("repo", f.parse("github.com/owner/repo").repo());
        assertEquals("repo", f.parse("git@github.com:owner/repo.git").repo());

        GitHubRepoFetcher.RepoRef branch = f.parse("https://github.com/owner/repo/tree/main");
        assertEquals("main", branch.ref());
        assertNull(branch.subdir());
        assertEquals("https://github.com/owner/repo/tree/main", branch.canonicalUrl());

        GitHubRepoFetcher.RepoRef sub = f.parse("https://github.com/owner/repo/tree/dev/src/main/java");
        assertEquals("dev", sub.ref());
        assertEquals("src/main/java", sub.subdir());
        assertEquals("https://github.com/owner/repo/tree/dev/src/main/java", sub.canonicalUrl());
    }

    @Test
    @DisplayName("parse отвергает не-GitHub ссылки и некорректные пути")
    void parseRejectsInvalidUrls() {
        GitHubRepoFetcher f = fetcher();
        assertThrows(IllegalArgumentException.class, () -> f.parse(null));
        assertThrows(IllegalArgumentException.class, () -> f.parse("  "));
        assertThrows(IllegalArgumentException.class, () -> f.parse("C:\\projects\\my-app"));
        assertThrows(IllegalArgumentException.class, () -> f.parse("https://gitlab.com/owner/repo"));
        assertThrows(IllegalArgumentException.class, () -> f.parse("https://github.com/onlyowner"));
        assertThrows(IllegalArgumentException.class, () -> f.parse("ftp://github.com/owner/repo"));
        assertThrows(IllegalArgumentException.class, () -> f.parse("https://github.com/../etc"));
        assertThrows(IllegalArgumentException.class, () -> f.parse("https://github.com/owner/repo/tree/.."));
        assertThrows(IllegalArgumentException.class, () -> f.parse("https://github.com/owner/repo/tree/main/../secret"));
    }

    @Test
    @DisplayName("looksLikeRepoUrl отличает ссылку на GitHub от локального пути")
    void looksLikeRepoUrl() {
        assertTrue(GitHubRepoFetcher.looksLikeRepoUrl("https://github.com/owner/repo"));
        assertTrue(GitHubRepoFetcher.looksLikeRepoUrl("http://www.github.com/owner/repo"));
        assertTrue(GitHubRepoFetcher.looksLikeRepoUrl("github.com/owner/repo"));
        assertTrue(GitHubRepoFetcher.looksLikeRepoUrl("git@github.com:owner/repo.git"));
        assertFalse(GitHubRepoFetcher.looksLikeRepoUrl("D:\\projects\\app"));
        assertFalse(GitHubRepoFetcher.looksLikeRepoUrl("https://gitlab.com/owner/repo"));
        assertFalse(GitHubRepoFetcher.looksLikeRepoUrl(null));
        assertFalse(GitHubRepoFetcher.looksLikeRepoUrl(""));
    }

    @Test
    @DisplayName("extractZip снимает корневой каталог GitHub-архива")
    void extractStripsRootDirectory(@TempDir Path dir) throws Exception {
        Path zip = dir.resolve("repo.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            addEntry(zos, "repo-main/", null);
            addEntry(zos, "repo-main/README.md", "# demo");
            addEntry(zos, "repo-main/src/main/java/A.java", "class A {}");
        }
        Path dest = dir.resolve("src");
        fetcher().extractZip(zip, dest);

        assertTrue(Files.exists(dest.resolve("README.md")));
        assertTrue(Files.exists(dest.resolve("src/main/java/A.java")));
        assertFalse(Files.exists(dest.resolve("repo-main")), "корневой каталог архива должен сниматься");
    }

    @Test
    @DisplayName("extractZip защищён от zip-slip и лимитов")
    void extractGuards(@TempDir Path dir) throws Exception {
        // zip-slip
        Path evil = dir.resolve("evil.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(evil))) {
            addEntry(zos, "repo-main/ok.txt", "ok");
            addEntry(zos, "../evil.txt", "evil");
        }
        Path dest = dir.resolve("out1");
        assertThrows(IOException.class, () -> fetcher().extractZip(evil, dest));
        assertFalse(Files.exists(dir.resolve("evil.txt")));

        // лимит числа файлов
        Path many = dir.resolve("many.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(many))) {
            addEntry(zos, "repo-main/a.txt", "1");
            addEntry(zos, "repo-main/b.txt", "2");
        }
        GitHubRepoFetcher small = new GitHubRepoFetcher("", 1_000_000, 1_000_000, 1,
                "http://127.0.0.1:1", "http://127.0.0.1:1");
        assertThrows(IOException.class, () -> small.extractZip(many, dir.resolve("out2")));

        // лимит распакованного размера
        GitHubRepoFetcher tiny = new GitHubRepoFetcher("", 1_000_000, 1, 100,
                "http://127.0.0.1:1", "http://127.0.0.1:1");
        assertThrows(IOException.class, () -> tiny.extractZip(many, dir.resolve("out3")));
    }

    @Test
    @DisplayName("fetch без токена: github.com/.../archive/HEAD.zip → редирект на codeload → распаковка")
    void fetchPublicRepositoryThroughWebArchive(@TempDir Path dir) throws Exception {
        byte[] zip = sampleZip();
        AtomicReference<String> requestedPath = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            if (path.equals("/owner/repo/archive/HEAD.zip")) {
                requestedPath.set(path);
                redirect(ex, "/codeload/archive.zip");
            } else if (path.equals("/codeload/archive.zip")) {
                respond(ex, 200, zip);
            } else {
                respond(ex, 404, "{\"message\":\"Not Found\"}".getBytes(StandardCharsets.UTF_8));
            }
        });
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            GitHubRepoFetcher f = new GitHubRepoFetcher("", 10_000_000, 20_000_000, 1000, base, base);
            Path work = dir.resolve("work");
            Path root = f.fetch("https://github.com/owner/repo", work);

            assertEquals("/owner/repo/archive/HEAD.zip", requestedPath.get());
            assertTrue(Files.exists(root.resolve("Hello.java")));
            assertTrue(Files.exists(root.resolve("pom.xml")));
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("fetch с токеном: GitHub API zipball, токен уходит в API и не уходит на codeload")
    void fetchPrivateRepositoryThroughApi(@TempDir Path dir) throws Exception {
        byte[] zip = sampleZip();
        AtomicReference<String> apiAuth = new AtomicReference<>();
        AtomicBoolean authLeakedToCodeload = new AtomicBoolean(false);
        AtomicReference<String> requestedPath = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            if (path.equals("/repos/owner/private-repo/zipball/main")) {
                requestedPath.set(path);
                apiAuth.set(ex.getRequestHeaders().getFirst("Authorization"));
                redirect(ex, "/codeload/signed.zip");
            } else if (path.equals("/codeload/signed.zip")) {
                if (ex.getRequestHeaders().getFirst("Authorization") != null) {
                    authLeakedToCodeload.set(true);
                }
                respond(ex, 200, zip);
            } else {
                respond(ex, 404, "{}".getBytes(StandardCharsets.UTF_8));
            }
        });
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            GitHubRepoFetcher f = new GitHubRepoFetcher("secret-token", 10_000_000, 20_000_000, 1000, base, base);
            Path root = f.fetch("https://github.com/owner/private-repo/tree/main", dir.resolve("work"));

            assertEquals("/repos/owner/private-repo/zipball/main", requestedPath.get());
            assertEquals("Bearer secret-token", apiAuth.get());
            assertFalse(authLeakedToCodeload.get(), "Authorization не должен уходить на codeload");
            assertTrue(Files.exists(root.resolve("Hello.java")));
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("fetch: 404 превращается в понятную ошибку")
    void fetchNotFoundError(@TempDir Path dir) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> respond(ex, 404, "{\"message\":\"Not Found\"}".getBytes(StandardCharsets.UTF_8)));
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            GitHubRepoFetcher f = new GitHubRepoFetcher("", 10_000_000, 20_000_000, 1000, base, base);
            IOException ex = assertThrows(IOException.class,
                    () -> f.fetch("https://github.com/owner/missing", dir.resolve("work")));
            assertTrue(ex.getMessage().contains("404") || ex.getMessage().contains("не найдены"),
                    "Сообщение должно объяснять причину: " + ex.getMessage());
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("fetch: подкаталог из /tree/<branch>/<subdir> используется как корень сканирования")
    void fetchSubdirectory(@TempDir Path dir) throws Exception {
        byte[] zip = sampleZip();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            if (ex.getRequestURI().getPath().endsWith("/archive/main.zip")) {
                respond(ex, 200, zip);
            } else {
                respond(ex, 404, new byte[0]);
            }
        });
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            GitHubRepoFetcher f = new GitHubRepoFetcher("", 10_000_000, 20_000_000, 1000, base, base);
            Path root = f.fetch("https://github.com/owner/repo/tree/main/sub", dir.resolve("work"));
            assertTrue(Files.isDirectory(root));
            assertEquals("sub", root.getFileName().toString());
            assertTrue(Files.exists(root.resolve("Demo.java")));

            assertThrows(IllegalArgumentException.class,
                    () -> f.fetch("https://github.com/owner/repo/tree/main/nope", dir.resolve("work2")));
        } finally {
            server.stop(0);
        }
    }

    // --- вспомогательные методы ---

    private static byte[] sampleZip() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            addEntry(zos, "repo-main/", null);
            addEntry(zos, "repo-main/Hello.java", "public class Hello {}");
            addEntry(zos, "repo-main/pom.xml", "<project/>");
            addEntry(zos, "repo-main/sub/Demo.java", "public class Demo {}");
        }
        return baos.toByteArray();
    }

    private static void addEntry(ZipOutputStream zos, String name, String content) throws IOException {
        zos.putNextEntry(new ZipEntry(name));
        if (content != null) {
            zos.write(content.getBytes(StandardCharsets.UTF_8));
        }
        zos.closeEntry();
    }

    private static void redirect(HttpExchange ex, String location) throws IOException {
        ex.getResponseHeaders().add("Location", location);
        ex.sendResponseHeaders(302, -1);
        ex.close();
    }

    private static void respond(HttpExchange ex, int status, byte[] body) throws IOException {
        ex.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
        if (body.length > 0) {
            try (OutputStream os = ex.getResponseBody()) {
                os.write(body);
            }
        }
        ex.close();
    }
}
