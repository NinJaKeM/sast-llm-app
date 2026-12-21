package kz.kaznitu.sast.scanner;

import kz.kaznitu.sast.model.Category;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Проверяет состав каталога правил SAST. */
class RuleCatalogTest {

    @Test
    @DisplayName("В каталоге 24 правила: 19 безопасности + 5 техдолга")
    void catalogComposition() {
        List<Rule> rules = RuleCatalog.rules();
        assertEquals(24, rules.size());
        long security = rules.stream().filter(r -> r.category() == Category.SECURITY).count();
        long techDebt = rules.stream().filter(r -> r.category() == Category.TECH_DEBT).count();
        assertEquals(19, security);
        assertEquals(5, techDebt);
    }

    @Test
    @DisplayName("Новые правила SAST-012…SAST-019 присутствуют с ожидаемыми CWE")
    void advancedRulesPresent() {
        assertEquals("CWE-918", RuleCatalog.byId("SAST-012").cwe());
        assertEquals("CWE-601", RuleCatalog.byId("SAST-013").cwe());
        assertEquals("CWE-917", RuleCatalog.byId("SAST-014").cwe());
        assertEquals("CWE-611", RuleCatalog.byId("SAST-015").cwe());
        assertEquals("CWE-942", RuleCatalog.byId("SAST-016").cwe());
        assertEquals("CWE-90", RuleCatalog.byId("SAST-017").cwe());
        assertEquals("CWE-79", RuleCatalog.byId("SAST-018").cwe());
        assertEquals("CWE-532", RuleCatalog.byId("SAST-019").cwe());
    }

    @Test
    @DisplayName("У правил безопасности заполнен CWE, у техдолга — нет")
    void cweConsistency() {
        for (Rule r : RuleCatalog.rules()) {
            if (r.category() == Category.SECURITY) {
                assertNotNull(r.cwe(), "Правило " + r.id() + " без CWE");
                assertTrue(r.cwe().startsWith("CWE-"));
            } else {
                assertNull(r.cwe(), "У техдолга " + r.id() + " не должно быть CWE");
            }
        }
    }

    @Test
    @DisplayName("Правило SQLi доступно по идентификатору и имеет CWE-89")
    void lookupById() {
        Rule sqli = RuleCatalog.byId("SAST-001");
        assertEquals("CWE-89", sqli.cwe());
        assertEquals(Category.SECURITY, sqli.category());
        assertThrows(IllegalArgumentException.class, () -> RuleCatalog.byId("SAST-999"));
    }

    @Test
    @DisplayName("Идентификаторы правил уникальны")
    void uniqueIds() {
        long distinct = RuleCatalog.rules().stream().map(Rule::id).distinct().count();
        assertEquals(RuleCatalog.rules().size(), distinct);
    }
}
