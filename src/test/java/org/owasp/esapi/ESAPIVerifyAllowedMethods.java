package org.owasp.esapi;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.owasp.esapi.errors.ConfigurationException;


public class ESAPIVerifyAllowedMethods {

    @Test
    public void verifyNulParamThrows() {
        assertThrows(IllegalArgumentException.class, () -> ESAPI.isMethodExplicityEnabled(null));
    }

    @Test
    public void verifyEmptyNoWhitespaceParameterThrows() {
        assertThrows(IllegalArgumentException.class, () -> ESAPI.isMethodExplicityEnabled(""));
    }

    @Test
    public void verifyEmptyOnlyWhitespaceParameterThrows() {
        assertThrows(IllegalArgumentException.class, () -> ESAPI.isMethodExplicityEnabled("   "));
    }

    @Test
    public void verifyEmptyOnlyTabWhitespaceParameterThrows() {
        assertThrows(IllegalArgumentException.class, () -> ESAPI.isMethodExplicityEnabled("\t"));
    }

    @Test
    public void verifyEmptyOnlyNewlineWhitespaceParameterThrows() {
        assertThrows(IllegalArgumentException.class, () -> ESAPI.isMethodExplicityEnabled("\n"));
    }

    @Test
    public void verifyNonEsapiPackageParameterThrows() {
        assertThrows(IllegalArgumentException.class, () -> ESAPI.isMethodExplicityEnabled("com.myPackage.myScope.method"));
    }

    @Test
    public void verifyUnknownMethodFailsEnableCheck() {
        assertFalse(ESAPI.isMethodExplicityEnabled("org.owasp.esapi.reference.DefaultEncoder.encodeForSQ"));
    }

    @Test
    public void verifyDefinedRestrictionIsCaught() {
        assertTrue(ESAPI.isMethodExplicityEnabled("org.owasp.esapi.reference.DefaultEncoder.encodeForSQL"));
    }

    @Test
    public void testMissingPropertyReturnsFalse() {
        try {
            SecurityConfiguration mockConfig = Mockito.mock(SecurityConfiguration.class);
            Mockito.when(mockConfig.getStringProp("ESAPI.dangerouslyAllowUnsafeMethods.methodNames")).thenThrow(ConfigurationException.class);
            ESAPI.override(mockConfig);

            assertFalse(ESAPI.isMethodExplicityEnabled("org.owasp.esapi.thisValueDoesNotMatter"));
            Mockito.verify(mockConfig, Mockito.times(1)).getStringProp("ESAPI.dangerouslyAllowUnsafeMethods.methodNames");
        } finally {
            ESAPI.override(null);
        }
    }

	
}
