package kz.kaznitu.sast.core;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/** Проверяет чтение контекста вокруг строки находки для промпта LLM. */
class CodeContextReaderTest {

    private Path createJavaFile(Path dir) throws Exception {
        Path file = dir.resolve("A.java");
        StringBuilder sb = new StringBuilder();
        for (int i = 1; i <= 12; i++) {
            sb.append("line ").append(i).append('\n');
        }
        Files.writeString(file, sb.toString());
        return file;
    }

    @Test
    @DisplayName("Возвращает строки вокруг находки с номерами и маркером > у строки находки")
    void readsWindowAroundLine(@TempDir Path dir) throws Exception {
        createJavaFile(dir);
        String ctx = CodeContextReader.readContext(dir, "A.java", 6, 2, 5000);

        assertNotNull(ctx);
        assertTrue(ctx.contains("> 6: line 6"), ctx);
        assertTrue(ctx.contains("  4: line 4"), ctx);
        assertTrue(ctx.contains("  5: line 5"), ctx);
        assertTrue(ctx.contains("  7: line 7"), ctx);
        assertTrue(ctx.contains("  8: line 8"), ctx);
        assertFalse(ctx.contains("3: line 3"), "Радиус 2 не должен захватывать строку 3");
    }

    @Test
    @DisplayName("Номера строк не выходят за границы файла")
    void clampsToFileBounds(@TempDir Path dir) throws Exception {
        createJavaFile(dir);
        String ctx = CodeContextReader.readContext(dir, "A.java", 1, 3, 5000);
        assertNotNull(ctx);
        assertTrue(ctx.startsWith("> 1: line 1"));
        assertTrue(ctx.contains("  4: line 4"));
        assertFalse(ctx.contains("5: line 5"));
    }

    @Test
    @DisplayName("Обрезает слишком длинный контекст по лимиту символов")
    void truncatesByMaxChars(@TempDir Path dir) throws Exception {
        createJavaFile(dir);
        String ctx = CodeContextReader.readContext(dir, "A.java", 6, 2, 20);
        assertNotNull(ctx);
        assertTrue(ctx.endsWith("…"));
        assertEquals(21, ctx.length());
    }

    @Test
    @DisplayName("Отсутствующий файл, неверная строка и выход за пределы проекта → null")
    void returnsNullOnInvalidInput(@TempDir Path dir) throws Exception {
        createJavaFile(dir);
        Path outside = dir.getParent().resolve("outside-secret.txt");
        Files.writeString(outside, "secret\n");
        try {
            assertNull(CodeContextReader.readContext(dir, "Missing.java", 1, 2, 1000));
            assertNull(CodeContextReader.readContext(dir, "A.java", 0, 2, 1000));
            assertNull(CodeContextReader.readContext(dir, "A.java", 999, 2, 1000));
            assertNull(CodeContextReader.readContext(dir, "../" + outside.getFileName(), 1, 2, 1000));
            assertNull(CodeContextReader.readContext(null, "A.java", 1, 2, 1000));
            assertNull(CodeContextReader.readContext(dir, null, 1, 2, 1000));
        } finally {
            Files.deleteIfExists(outside);
        }
    }
}
