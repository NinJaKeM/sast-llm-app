package kz.kaznitu.sast.scanner;

import kz.kaznitu.sast.model.Category;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Проверяет состав каталога правил SAST. */
class RuleCatalogTest {

    @Test
    @DisplayName("В каталоге 16 правил: 11 безопасности + 5 техдолга")
    void catalogComposition() {
        List<Rule> rules = RuleCatalog.rules();
        assertEquals(16, rules.size());
        long security = rules.stream().filter(r -> r.category() == Category.SECURITY).count();
        long techDebt = rules.stream().filter(r -> r.category() == Category.TECH_DEBT).count();
        assertEquals(11, security);
        assertEquals(5, techDebt);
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
