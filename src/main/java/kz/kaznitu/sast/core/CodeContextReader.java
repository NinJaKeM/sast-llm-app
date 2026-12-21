package kz.kaznitu.sast.core;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Читает фрагмент исходного файла вокруг строки находки — контекст для промпта LLM
 * (соседние строки метода/конфига, а не только одна строка-сниппет).
 */
public final class CodeContextReader {

    private CodeContextReader() {
    }

    /**
     * @param root         корень сканируемого проекта
     * @param relativeFile путь файла относительно корня (как в находке)
     * @param line         1-based номер строки находки
     * @param radius       сколько строк до и после включить
     * @param maxChars     максимальная длина результата
     * @return контекст с номерами строк (строка находки помечена {@code >}) или null
     */
    public static String readContext(Path root, String relativeFile, int line, int radius, int maxChars) {
        if (root == null || relativeFile == null || relativeFile.isBlank() || line < 1) {
            return null;
        }
        try {
            Path base = root.toAbsolutePath().normalize();
            Path file = base.resolve(relativeFile).normalize();
            // защита от выхода за пределы сканируемого проекта
            if (!file.startsWith(base) || !Files.isRegularFile(file)) {
                return null;
            }
            List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            if (lines.isEmpty() || line > lines.size()) {
                return null;
            }
            int from = Math.max(0, line - 1 - Math.max(0, radius));
            int to = Math.min(lines.size() - 1, line - 1 + Math.max(0, radius));
            StringBuilder sb = new StringBuilder();
            for (int i = from; i <= to; i++) {
                sb.append(i == line - 1 ? "> " : "  ").append(i + 1).append(": ").append(lines.get(i)).append('\n');
                if (sb.length() >= maxChars) {
                    return sb.substring(0, maxChars) + "…";
                }
            }
            return sb.toString();
        } catch (Exception e) {
            // контекст — необязательное обогащение: при ошибке чтения просто пропускаем
            return null;
        }
    }
}
