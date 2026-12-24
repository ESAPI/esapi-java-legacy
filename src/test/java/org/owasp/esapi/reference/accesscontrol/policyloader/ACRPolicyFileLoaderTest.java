package org.owasp.esapi.reference.accesscontrol.policyloader;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.esapi.AccessController;
import org.owasp.esapi.ESAPI;
import org.owasp.esapi.errors.AccessControlException;
/**
 * Answers the question: Is the policy file being loaded properly?
 * @author Mike H. Fauzy
 */
public class ACRPolicyFileLoaderTest {

    protected AccessController accessController;

    @BeforeEach
    public void setUp() throws Exception {
        accessController = ESAPI.accessController();
    }
    @Test
    public void testSetup() throws AccessControlException {
        /**
         * This tests the policy file
         */
        ACRPolicyFileLoader policyDescriptor = new ACRPolicyFileLoader();
        PolicyDTO policyDTO = policyDescriptor.load();
        Map accessControlRules = policyDTO.getAccessControlRules();
        assertTrue(!accessControlRules
                .isEmpty(), "Some AccessControlRules are loaded");
        assertTrue(accessControlRules
                .containsKey("AlwaysTrue"), "Access Control Map Contains AlwaysTrue");
        assertTrue(accessControlRules.containsKey("AlwaysFalse"), "Access Control Map Contains AlwaysFalse");
        assertTrue(accessControlRules.containsKey("EchoRuntimeParameter"), "Access Control Map Contains EchoRuntimeParameter");
        assertTrue(accessControlRules.containsKey("EchoPolicyParameter"), "Access Control Map Contains EchoPolicyParameter");
    }

    @Test
    public void isAuthorizedEchoPolicyParameter() {
        assertEquals(accessController
                .isAuthorized("EchoPolicyParameter", null), true, "EchoPolicyParameter");
        assertEquals(accessController
                .isAuthorized("EchoRuntimeParameterClassCastException", null), false, "EchoRuntimeParameterClassCastException");
        // Policy parameter value null, empty or missing. (TODO add more fail
        // state tests
        // assertEquals(// accessController.isAuthorized("EchoRuntimeParameterValueNull", null), // false, "EchoRuntimeParameterValueNull");
        // assertEquals(// accessController.isAuthorized("EchoRuntimeParameterValueEmpty",
        // null), false, "EchoRuntimeParameterValueEmpty");
        // assertEquals(// accessController.isAuthorized("EchoRuntimeParameterValueMissing",
        // null), false, "EchoRuntimeParameterValueMissing");
    }

    @Test
    public void enforceAuthorizationRuleNotFoundNullKey() throws AccessControlException {
        assertThrows (AccessControlException.class, () -> {
            accessController.assertAuthorized(null, null);
        });
    }
}
