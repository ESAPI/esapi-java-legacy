package org.owasp.esapi.waf.actions;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

public class ActionTest {

    @Test
    public void assertDefaultState() {
        Action uit = new Action() {};
        assertTrue(uit.failedRule());
        assertTrue(uit.isActionNecessary());
    }
    
    @Test
    public void assertSettersGetters() {
        Action uit = new Action() {};
        uit.setActionNecessary(false);
        uit.setFailed(false);
        assertFalse(uit.failedRule());
        assertFalse(uit.isActionNecessary());
    }
}
