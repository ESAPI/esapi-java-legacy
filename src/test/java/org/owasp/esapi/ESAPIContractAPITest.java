package org.owasp.esapi;

import org.junit.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.owasp.esapi.util.ObjFactory;

import static org.junit.Assert.assertSame;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;

public class ESAPIContractAPITest {

    @Test
    public void testValidatorFromConfiguration() {
        SecurityConfiguration mockSecConfig = Mockito.mock(SecurityConfiguration.class);
        Validator mockValidator = Mockito.mock(Validator.class);

        Mockito.when(mockSecConfig.getValidationImplementation())
                .thenReturn("MOCK_TEST_VALIDATOR");

        try (MockedStatic<ObjFactory> factory = Mockito.mockStatic(ObjFactory.class)) {
            factory.when(() -> ObjFactory.<SecurityConfiguration>make(
                    anyString(), eq("SecurityConfiguration")))
                    .thenReturn(mockSecConfig);
            factory.when(() -> ObjFactory.<Validator>make(
                    eq("MOCK_TEST_VALIDATOR"), eq("Validator")))
                    .thenReturn(mockValidator);

            assertSame(
                    "ESAPI Configuration should return Validator as specified by the SecurityConfiguration",
                    mockValidator,
                    ESAPI.validator());

            factory.verify(() -> ObjFactory.<SecurityConfiguration>make(
                    anyString(), eq("SecurityConfiguration")), Mockito.times(1));
            factory.verify(() -> ObjFactory.<Validator>make(
                    eq("MOCK_TEST_VALIDATOR"), eq("Validator")), Mockito.times(1));
            factory.verifyNoMoreInteractions();

            Mockito.verify(mockSecConfig, Mockito.times(1))
                    .getValidationImplementation();
        }
    }
}