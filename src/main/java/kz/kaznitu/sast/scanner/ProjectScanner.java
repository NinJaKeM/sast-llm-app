package kz.kaznitu.sast.scanner;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.ast.CompilationUnit;
import kz.kaznitu.sast.model.Finding;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Обходит каталог проекта. Сначала разбирает все .java в AST и строит общий
 * межпроцедурный движок {@link TaintEngine}, затем прогоняет детекторы: Java —
 * через {@link AstJavaScanner}, конфигурации — через {@link ConfigLineScanner}.
 */
@Component
public class ProjectScanner {

    private static final Logger log = LoggerFactory.getLogger(ProjectScanner.class);

    private static final Set<String> SKIP_DIRS = Set.of(
            "target", "build", "out", "node_modules", ".git", ".idea", ".mvn", "data");

    private static final Set<String> CONFIG_EXT = Set.of("properties", "yml", "yaml", "xml");

    private final Set<String> extensions;
    private final long maxFileBytes;

    private final AstJavaScanner astScanner = new AstJavaScanner();
    private final ConfigLineScanner configScanner = new ConfigLineScanner();

    public ProjectScanner(
            @Value("${sast.scan.extensions:java,properties,yml,yaml,xml}") String extensions,
            @Value("${sast.scan.max-file-bytes:1048576}") long maxFileBytes) {
        this.extensions = Stream.of(extensions.split(","))
                .map(String::trim).map(String::toLowerCase)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toSet());
        this.maxFileBytes = maxFileBytes;
    }

    public static class ScanResult {
        public final List<Finding> findings;
        public final int scannedFiles;

        public ScanResult(List<Finding> findings, int scannedFiles) {
            this.findings = findings;
            this.scannedFiles = scannedFiles;
        }
    }

    /** Разобранный Java-файл: относительный путь, AST и строки (для сниппетов). */
    private record ParsedJava(String relative, CompilationUnit cu, List<String> lines) {
    }

    public ScanResult scan(Path root) throws IOException {
        if (!Files.exists(root)) {
            throw new IllegalArgumentException("Путь не существует: " + root);
        }
        List<Path> files;
        try (Stream<Path> paths = Files.walk(root)) {
            files = paths
                    .filter(Files::isRegularFile)
                    .filter(this::notInSkippedDir)
                    .filter(p -> extensions.contains(extensionOf(p)))
                    .filter(this::withinSizeLimit)
                    .toList();
        }

        JavaParser parser = new JavaParser(
                new ParserConfiguration().setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_21));

        // 1-й проход: разбираем все .java в AST
        List<ParsedJava> javaFiles = new ArrayList<>();
        List<CompilationUnit> units = new ArrayList<>();
        List<Path> configFiles = new ArrayList<>();
        for (Path file : files) {
            String ext = extensionOf(file);
            String relative = root.relativize(file).toString().replace('\\', '/');
            if ("java".equals(ext)) {
                try {
                    List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
                    try (InputStream in = Files.newInputStream(file)) {
                        ParseResult<CompilationUnit> result = parser.parse(in);
                        if (result.getResult().isPresent()) {
                            CompilationUnit cu = result.getResult().get();
                            javaFiles.add(new ParsedJava(relative, cu, lines));
                            units.add(cu);
                        } else {
                            log.debug("Не удалось разобрать {} — пропуск", relative);
                        }
                    }
                } catch (Exception e) {
                    log.warn("Ошибка разбора {}: {}", relative, e.getMessage());
                }
            } else if (CONFIG_EXT.contains(ext)) {
                configFiles.add(file);
            }
        }

        // межпроцедурный движок потоков данных на всём проекте
        TaintEngine engine = new TaintEngine(units);

        // 2-й проход: детекторы
        List<Finding> findings = new ArrayList<>();
        AtomicInteger counter = new AtomicInteger();
        for (ParsedJava pj : javaFiles) {
            astScanner.scan(pj.cu(), pj.relative(), pj.lines(), engine, findings, counter);
        }
        for (Path file : configFiles) {
            String relative = root.relativize(file).toString().replace('\\', '/');
            configScanner.scan(file, relative, extensionOf(file), findings, counter);
        }

        int scanned = javaFiles.size() + configFiles.size();
        log.info("Просканировано файлов: {}, найдено сигналов: {}", scanned, findings.size());
        return new ScanResult(findings, scanned);
    }

    private boolean withinSizeLimit(Path p) {
        try {
            return Files.size(p) <= maxFileBytes;
        } catch (IOException e) {
            return false;
        }
    }

    private boolean notInSkippedDir(Path p) {
        for (Path part : p) {
            if (SKIP_DIRS.contains(part.toString())) {
                return false;
            }
        }
        return true;
    }

    private static String extensionOf(Path p) {
        String name = p.getFileName().toString();
        int dot = name.lastIndexOf('.');
        return dot >= 0 ? name.substring(dot + 1).toLowerCase() : "";
    }
}
