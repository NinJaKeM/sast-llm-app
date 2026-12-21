package kz.kaznitu.sast.repo;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Загружает исходники GitHub-репозитория по URL во временный каталог.
 *
 * <p>Поддерживаются ссылки вида:</p>
 * <ul>
 *   <li>{@code https://github.com/owner/repo} (и {@code www.github.com}, без схемы, {@code .git},
 *       {@code git@github.com:owner/repo.git});</li>
 *   <li>{@code https://github.com/owner/repo/tree/<branch>} — конкретная ветка/тег;</li>
 *   <li>{@code https://github.com/owner/repo/tree/<branch>/<subdir>} — подкаталог репозитория.</li>
 * </ul>
 *
 * <p>Скачивается zip-архив без необходимости устанавливать git. Для приватных репозиториев
 * (и обхода лимитов GitHub API) используется токен из {@code GITHUB_TOKEN} / {@code GH_TOKEN}
 * или настройки {@code sast.repo.github-token}. Распаковка защищена от zip-slip и ограничена
 * по размеру и числу файлов.</p>
 */
@Component
public class GitHubRepoFetcher {

    private static final Logger log = LoggerFactory.getLogger(GitHubRepoFetcher.class);

    private static final Pattern SEGMENT = Pattern.compile("[A-Za-z0-9_.-]+");
    private static final Pattern REF = Pattern.compile("[A-Za-z0-9_.-]+");
    private static final int MAX_REDIRECTS = 5;

    private final HttpClient http;
    private final String token;
    private final long maxArchiveBytes;
    private final long maxExtractBytes;
    private final int maxFiles;
    private final String webBase;
    private final String apiBase;

    @Autowired
    public GitHubRepoFetcher(
            @Value("${sast.repo.github-token:}") String token,
            @Value("${sast.repo.max-archive-bytes:104857600}") long maxArchiveBytes,
            @Value("${sast.repo.max-extract-bytes:314572800}") long maxExtractBytes,
            @Value("${sast.repo.max-files:20000}") int maxFiles) {
        this(token, maxArchiveBytes, maxExtractBytes, maxFiles,
                "https://github.com", "https://api.github.com");
    }

    /** Конструктор с настраиваемыми базовыми URL (используется в тестах с локальным сервером). */
    GitHubRepoFetcher(String token, long maxArchiveBytes, long maxExtractBytes, int maxFiles,
                      String webBase, String apiBase) {
        this.token = token == null ? "" : token.trim();
        this.maxArchiveBytes = maxArchiveBytes;
        this.maxExtractBytes = maxExtractBytes;
        this.maxFiles = maxFiles;
        this.webBase = stripTrailingSlash(webBase);
        this.apiBase = stripTrailingSlash(apiBase);
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /**
     * Разобранная ссылка на GitHub-репозиторий.
     *
     * @param owner  владелец (пользователь/организация)
     * @param repo   имя репозитория (без {@code .git})
     * @param ref    ветка/тег/коммит или null (ветка по умолчанию)
     * @param subdir подкаталог внутри репозитория или null
     */
    public record RepoRef(String owner, String repo, String ref, String subdir) {

        /** Нормализованная ссылка для отображения в отчёте и списке прогонов. */
        public String canonicalUrl() {
            String base = "https://github.com/" + owner + "/" + repo;
            if (ref == null) {
                return base;
            }
            return base + "/tree/" + ref + (subdir == null || subdir.isBlank() ? "" : "/" + subdir);
        }

        public String fullName() {
            return owner + "/" + repo;
        }
    }

    /** Проверяет и разбирает ссылку на GitHub-репозиторий. */
    public RepoRef parse(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Не указан URL репозитория.");
        }
        String s = raw.trim();
        if (s.startsWith("git@github.com:")) {
            s = "https://github.com/" + s.substring("git@github.com:".length());
        } else if (!s.contains("://")) {
            if (s.toLowerCase(Locale.ROOT).startsWith("github.com/")) {
                s = "https://" + s;
            } else {
                throw new IllegalArgumentException(
                        "Ожидается ссылка на GitHub вида https://github.com/owner/repo");
            }
        }

        URI uri;
        try {
            uri = URI.create(s);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Некорректный URL: " + raw);
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        boolean supportedHost = host.equals("github.com") || host.equals("www.github.com");
        if (!(scheme.equals("https") || scheme.equals("http")) || !supportedHost) {
            throw new IllegalArgumentException(
                    "Поддерживаются только ссылки на GitHub (github.com), получено: "
                            + (host.isBlank() ? raw : host));
        }

        String path = uri.getPath() == null ? "" : uri.getPath();
        List<String> parts = new ArrayList<>();
        for (String p : path.split("/")) {
            if (!p.isBlank()) {
                parts.add(p);
            }
        }
        if (parts.size() < 2) {
            throw new IllegalArgumentException("В ссылке нет owner/repo: " + raw);
        }
        String owner = parts.get(0);
        String repo = parts.get(1);
        if (repo.toLowerCase(Locale.ROOT).endsWith(".git")) {
            repo = repo.substring(0, repo.length() - 4);
        }
        if (!validName(owner) || !validName(repo)) {
            throw new IllegalArgumentException("Некорректное имя владельца или репозитория в URL: " + raw);
        }

        String ref = null;
        String subdir = null;
        if (parts.size() >= 4 && ("tree".equals(parts.get(2)) || "blob".equals(parts.get(2)))) {
            ref = parts.get(3);
            if (!REF.matcher(ref).matches() || ref.equals(".") || ref.equals("..")) {
                throw new IllegalArgumentException(
                        "Некорректная ветка/тег в URL (допустимы буквы, цифры, '.', '_', '-'): " + ref);
            }
            if (parts.size() > 4) {
                List<String> sub = parts.subList(4, parts.size());
                for (String seg : sub) {
                    if (seg.equals("..") || seg.equals(".")) {
                        throw new IllegalArgumentException("Некорректный путь внутри репозитория: " + raw);
                    }
                }
                subdir = String.join("/", sub);
            }
        }
        return new RepoRef(owner, repo, ref, subdir);
    }

    /** Является ли строка ссылкой на GitHub-репозиторий (для выбора сценария в API). */
    public static boolean looksLikeRepoUrl(String value) {
        if (value == null) {
            return false;
        }
        String s = value.trim().toLowerCase(Locale.ROOT);
        return s.startsWith("http://github.com/") || s.startsWith("https://github.com/")
                || s.startsWith("http://www.github.com/") || s.startsWith("https://www.github.com/")
                || s.startsWith("github.com/") || s.startsWith("git@github.com:");
    }

    /**
     * Скачивает и распаковывает репозиторий в {@code workDir}, возвращает корень для сканирования.
     * Вызывающий код отвечает за удаление {@code workDir} после анализа.
     */
    public Path fetch(String repoUrl, Path workDir) throws IOException, InterruptedException {
        RepoRef ref = parse(repoUrl);
        Files.createDirectories(workDir);
        Path zipFile = workDir.resolve("repo.zip");
        log.info("Загрузка репозитория {} (ветка: {}, каталог: {})",
                ref.fullName(), ref.ref() == null ? "по умолчанию" : ref.ref(),
                ref.subdir() == null ? "/" : ref.subdir());
        downloadArchive(ref, zipFile);
        Path extracted = workDir.resolve("src");
        extractZip(zipFile, extracted);

        Path root = extracted;
        if (ref.subdir() != null && !ref.subdir().isBlank()) {
            Path sub = extracted.resolve(ref.subdir()).normalize();
            if (!sub.startsWith(extracted)) {
                throw new IllegalArgumentException("Некорректный путь внутри репозитория: " + ref.subdir());
            }
            if (!Files.isDirectory(sub)) {
                throw new IllegalArgumentException(
                        "Каталог '" + ref.subdir() + "' не найден в репозитории " + ref.fullName());
            }
            root = sub;
        }
        log.info("Репозиторий {} распакован: {}", ref.fullName(), root);
        return root;
    }

    // --- загрузка ---

    private void downloadArchive(RepoRef ref, Path zipFile) throws IOException, InterruptedException {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("User-Agent", "sast-llm-app");
        URI uri;
        if (!token.isEmpty()) {
            // GitHub API zipball: работает для приватных репозиториев и не упирается в лимиты codeload.
            String refPart = ref.ref() == null ? "" : "/" + ref.ref();
            uri = URI.create(apiBase + "/repos/" + ref.owner() + "/" + ref.repo() + "/zipball" + refPart);
            headers.put("Authorization", "Bearer " + token);
            headers.put("Accept", "application/vnd.github+json");
            headers.put("X-GitHub-Api-Version", "2022-11-28");
        } else {
            String refName = ref.ref() == null ? "HEAD" : ref.ref();
            uri = URI.create(webBase + "/" + ref.owner() + "/" + ref.repo() + "/archive/" + refName + ".zip");
            headers.put("Accept", "application/zip, application/octet-stream, */*");
        }

        HttpResponse<InputStream> response = sendFollowingRedirects(uri, headers);
        try (InputStream body = response.body()) {
            int status = response.statusCode();
            if (status != 200) {
                String text = "";
                if (body != null) {
                    text = new String(body.readNBytes(3000), StandardCharsets.UTF_8);
                }
                String hint = switch (status) {
                    case 404 -> "репозиторий, ветка или путь не найдены (для приватного репозитория задайте GITHUB_TOKEN)";
                    case 401, 403 -> "доступ запрещён (проверьте GITHUB_TOKEN и права на репозиторий)";
                    case 429 -> "превышен лимит запросов к GitHub, повторите позже";
                    default -> "GitHub вернул HTTP " + status;
                };
                throw new IOException("Не удалось скачать репозиторий " + ref.fullName() + ": " + hint
                        + (text.isBlank() ? "" : " (" + truncate(text, 200) + ")"));
            }
            if (body == null) {
                throw new IOException("Пустой ответ GitHub при скачивании " + ref.fullName());
            }
            copyLimited(body, zipFile, maxArchiveBytes,
                    "Архив репозитория больше допустимого размера (" + maxArchiveBytes + " байт)");
        }
    }

    private HttpResponse<InputStream> sendFollowingRedirects(URI uri, Map<String, String> headers)
            throws IOException, InterruptedException {
        Map<String, String> currentHeaders = new LinkedHashMap<>(headers);
        for (int redirects = 0; redirects <= MAX_REDIRECTS; redirects++) {
            HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(120))
                    .GET();
            currentHeaders.forEach(builder::header);
            HttpResponse<InputStream> response =
                    http.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
            int status = response.statusCode();
            boolean isRedirect = status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
            if (!isRedirect) {
                return response;
            }
            String location = response.headers().firstValue("Location").orElse(null);
            if (response.body() != null) {
                response.body().close();
            }
            if (location == null) {
                throw new IOException("GitHub вернул редирект без заголовка Location");
            }
            // На codeload (signed URL) токен передавать не нужно; убираем Authorization.
            currentHeaders.remove("Authorization");
            uri = uri.resolve(location);
        }
        throw new IOException("Слишком много редиректов при скачивании архива GitHub");
    }

    private static void copyLimited(InputStream in, Path dest, long maxBytes, String errorMessage)
            throws IOException {
        long total = 0;
        byte[] buf = new byte[8192];
        try (OutputStream out = Files.newOutputStream(dest)) {
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > maxBytes) {
                    throw new IOException(errorMessage);
                }
                out.write(buf, 0, n);
            }
        }
    }

    // --- распаковка ---

    /**
     * Распаковывает zip-архив GitHub-репозитория в {@code dest}, снимая общий корневой каталог
     * ({@code repo-branch/}). Защищён от zip-slip и ограничен по размеру/числу файлов.
     */
    void extractZip(Path zipFile, Path dest) throws IOException {
        Files.createDirectories(dest);
        long totalBytes = 0;
        int fileCount = 0;
        String rootPrefix = null;
        byte[] buf = new byte[8192];

        try (ZipInputStream zis = new ZipInputStream(
                new BufferedInputStream(Files.newInputStream(zipFile)))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().replace('\\', '/');
                if (name.isBlank()) {
                    zis.closeEntry();
                    continue;
                }
                // Явно отвергаем любые попытки выйти за пределы каталога распаковки.
                for (String seg : name.split("/")) {
                    if (seg.equals("..")) {
                        throw new IOException("Недопустимый путь в архиве (zip slip): " + name);
                    }
                }
                if (rootPrefix == null) {
                    int slash = name.indexOf('/');
                    rootPrefix = slash > 0 ? name.substring(0, slash + 1) : "";
                }
                String rel = name.startsWith(rootPrefix) ? name.substring(rootPrefix.length()) : name;
                while (rel.startsWith("/")) {
                    rel = rel.substring(1);
                }
                if (rel.isBlank()) {
                    zis.closeEntry();
                    continue;
                }
                Path target = dest.resolve(rel).normalize();
                if (!target.startsWith(dest)) {
                    throw new IOException("Недопустимый путь в архиве (zip slip): " + name);
                }
                if (entry.isDirectory()) {
                    Files.createDirectories(target);
                } else {
                    if (++fileCount > maxFiles) {
                        throw new IOException("В архиве слишком много файлов (> " + maxFiles + ")");
                    }
                    if (target.getParent() != null) {
                        Files.createDirectories(target.getParent());
                    }
                    try (OutputStream out = Files.newOutputStream(target)) {
                        int n;
                        while ((n = zis.read(buf)) != -1) {
                            totalBytes += n;
                            if (totalBytes > maxExtractBytes) {
                                throw new IOException("Распакованный репозиторий больше допустимого размера ("
                                        + maxExtractBytes + " байт)");
                            }
                            out.write(buf, 0, n);
                        }
                    }
                }
                zis.closeEntry();
            }
        }
    }

    /** Рекурсивно удаляет временный каталог (ошибки только логируются). */
    public void deleteRecursively(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // временный каталог — лучшее усилие
                }
            });
        } catch (IOException e) {
            log.warn("Не удалось удалить временный каталог {}: {}", dir, e.getMessage());
        }
    }

    private static boolean validName(String s) {
        return SEGMENT.matcher(s).matches() && !s.equals(".") && !s.equals("..");
    }

    private static String stripTrailingSlash(String s) {
        String r = s == null ? "" : s.trim();
        while (r.endsWith("/")) {
            r = r.substring(0, r.length() - 1);
        }
        return r;
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() > max ? s.substring(0, max) + "…" : s;
    }
}
