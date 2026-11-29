package kz.kaznitu.sast.scanner;

import kz.kaznitu.sast.model.Finding;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;

/**
 * Построчный сканер конфигурационных файлов (.properties / .yml / .yaml / .xml).
 * Для них AST неприменим, поэтому используются регулярные выражения из
 * {@link RuleCatalog} (правила, применимые к данному расширению).
 */
public class ConfigLineScanner {

    private static final Logger log = LoggerFactory.getLogger(ConfigLineScanner.class);

    public void scan(Path file, String relative, String ext, List<Finding> out, AtomicInteger counter) {
        List<String> lines;
        try {
            lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            log.warn("Не удалось прочитать {}: {}", relative, e.getMessage());
            return;
        }
        for (int i = 0; i < lines.size(); i++) {
            String content = lines.get(i);
            if (content.isBlank() || content.trim().startsWith("#")) {
                continue;
            }
            for (Rule rule : RuleCatalog.rules()) {
                if (!rule.appliesTo(ext) || rule.appliesTo("java")) {
                    // пропускаем Java-правила — ими занимается AST-сканер
                    continue;
                }
                Matcher m = rule.pattern().matcher(content);
                if (m.find()) {
                    String id = rule.id() + "-" + counter.incrementAndGet();
                    out.add(new Finding(id, rule.id(), rule.name(), rule.category(), rule.cwe(),
                            rule.severity(), relative, i + 1, content.trim()));
                }
            }
        }
    }
}
