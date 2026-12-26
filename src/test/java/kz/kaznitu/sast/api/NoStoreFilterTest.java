package kz.kaznitu.sast.api;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.*;

/** Verifies that UI/API responses are sent with no-store headers to prevent stale pages. */
class NoStoreFilterTest {

    @Test
    @DisplayName("Adds Cache-Control: no-store and delegates the request")
    void addsNoStoreHeaders() throws Exception {
        NoStoreFilter filter = new NoStoreFilter();
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(req, resp, chain);

        assertNotNull(chain.getRequest(), "Filter chain must be invoked");
        assertTrue(resp.getHeader("Cache-Control").contains("no-store"));
        assertEquals("no-cache", resp.getHeader("Pragma"));
        assertNotNull(resp.getHeader("Expires"), "Expires header should be set to the epoch");
        assertTrue(resp.getHeader("Expires").contains("1970"), "Expires header should point to the past");
    }
}
