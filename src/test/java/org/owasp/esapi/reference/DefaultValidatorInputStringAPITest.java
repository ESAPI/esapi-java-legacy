package org.owasp.esapi.reference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

import java.lang.reflect.Method;
import java.util.regex.Pattern;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.owasp.esapi.ESAPI;
import org.owasp.esapi.Encoder;
import org.owasp.esapi.SecurityConfiguration;
import org.owasp.esapi.ValidationErrorList;
import org.owasp.esapi.errors.ValidationException;
import org.owasp.esapi.reference.validation.StringValidationRule;

/**
 * This class contains a subsection of tests of the DefaultValidator class
 * SPECIFIC TO THE INPUT 'STRING' VALIDATION API.
 */
public class DefaultValidatorInputStringAPITest {
    private static final Pattern TEST_PATTERN = Pattern.compile("");

    private SecurityConfiguration mockSecConfig;
    private Encoder mockEncoder;

    private MockedStatic<ESAPI> esapiStatic;
    private MockedConstruction<StringValidationRule> stringRuleConstruction;

    private ValidationException validationEx;
    private String contextStr;
    private boolean throwValidationEx;

    private DefaultValidator uit;
    private String testValidatorType;
    private String validatorResultString;
    private int testMaximumLength;

    @BeforeEach
    public void setup(TestInfo testInfo) {
        String methodName = testInfo.getTestMethod().map(Method::getName).orElse("unknown");
        contextStr = methodName;
        testValidatorType = methodName + "_validator_type";
        validatorResultString = methodName + "_validator_result";
        testMaximumLength = methodName.length();
        throwValidationEx = false;

        validationEx = new ValidationException(contextStr, contextStr);

        mockSecConfig = mock(SecurityConfiguration.class);
        mockEncoder = mock(Encoder.class);
        uit = new DefaultValidator(mockEncoder);

        stringRuleConstruction = mockConstruction(StringValidationRule.class, (mock, ctx) -> {
            assertEquals(testValidatorType, ctx.arguments().get(0));
            assertSame(mockEncoder, ctx.arguments().get(1));
            if (throwValidationEx) {
                doThrow(validationEx).when(mock).getValid(anyString(), anyString());
            } else {
                doReturn(validatorResultString).when(mock).getValid(anyString(), anyString());
            }
        });

        esapiStatic = mockStatic(ESAPI.class);
        esapiStatic.when(ESAPI::securityConfiguration).thenReturn(mockSecConfig);

        when(mockSecConfig.getValidationPattern(testValidatorType)).thenReturn(TEST_PATTERN);
    }

    @AfterEach
    public void verifyDelegateCalls() {
        try {
            verify(mockSecConfig, times(1)).getValidationPattern(testValidatorType);
            verifyNoMoreInteractions(mockSecConfig, mockEncoder);
            if (!stringRuleConstruction.constructed().isEmpty()) {
                verifyNoMoreInteractions(stringRuleConstruction.constructed().get(0));
            }
        } finally {
            if (esapiStatic != null) {
                esapiStatic.close();
            }
            if (stringRuleConstruction != null) {
                stringRuleConstruction.close();
            }
        }
    }

    @Test
    public void getValidInputNullAllowedPassthrough() throws Exception {
        String safeValue = uit.getValidInput(contextStr, contextStr, testValidatorType, testMaximumLength, true);
        assertEquals(validatorResultString, safeValue);

        StringValidationRule ruleMock = stringRuleConstruction.constructed().get(0);
        verify(ruleMock, times(1)).addWhitelistPattern(TEST_PATTERN);
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(0)).setAllowNull(false);
        verify(ruleMock, times(1)).setMaximumLength(testMaximumLength);
        verify(ruleMock, times(1)).setCanonicalize(true);
        verify(ruleMock, times(1)).getValid(contextStr, contextStr);
    }

    @Test
    public void getValidInputNullNotAllowedPassthrough() throws Exception {
        String safeValue = uit.getValidInput(contextStr, contextStr, testValidatorType, testMaximumLength, false);
        assertEquals(validatorResultString, safeValue);

        StringValidationRule ruleMock = stringRuleConstruction.constructed().get(0);
        verify(ruleMock, times(1)).addWhitelistPattern(TEST_PATTERN);
        verify(ruleMock, times(0)).setAllowNull(true);
        verify(ruleMock, times(1)).setAllowNull(false);
        verify(ruleMock, times(1)).setMaximumLength(testMaximumLength);
        verify(ruleMock, times(1)).setCanonicalize(true);
        verify(ruleMock, times(1)).getValid(contextStr, contextStr);
    }

    @Test
    public void getValidInputNullPatternThrows() {
        when(mockSecConfig.getValidationPattern(testValidatorType)).thenReturn(null);

        IllegalArgumentException thrown = assertThrows(IllegalArgumentException.class,
                () -> uit.getValidInput(contextStr, contextStr, testValidatorType, testMaximumLength, true));
        assertTrue(thrown.getMessage().contains(testValidatorType + "] was not set via the ESAPI validation configuration"));
    }

    @Test
    public void getValidInputValidationExceptionPropagates() throws Exception {
        throwValidationEx = true;

        ValidationException thrown = assertThrows(ValidationException.class,
                () -> uit.getValidInput(contextStr, contextStr, testValidatorType, testMaximumLength, true));
        assertSame(validationEx, thrown);

        StringValidationRule ruleMock = stringRuleConstruction.constructed().get(0);
        verify(ruleMock, times(1)).addWhitelistPattern(TEST_PATTERN);
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(0)).setAllowNull(false);
        verify(ruleMock, times(1)).setMaximumLength(testMaximumLength);
        verify(ruleMock, times(1)).setCanonicalize(true);
        verify(ruleMock, times(1)).getValid(contextStr, contextStr);
    }

    @Test
    public void getValidInputValidationExceptionErrorList() throws Exception {
        throwValidationEx = true;
        ValidationErrorList errorList = spy(new ValidationErrorList());

        String result = uit.getValidInput(contextStr, contextStr, testValidatorType, testMaximumLength, true, errorList);
        assertTrue(result.isEmpty());
        assertEquals(1, errorList.size());
        assertEquals(validationEx, errorList.getError(contextStr));

        StringValidationRule ruleMock = stringRuleConstruction.constructed().get(0);
        verify(ruleMock, times(1)).addWhitelistPattern(TEST_PATTERN);
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(0)).setAllowNull(false);
        verify(ruleMock, times(1)).setMaximumLength(testMaximumLength);
        verify(ruleMock, times(1)).setCanonicalize(true);
        verify(ruleMock, times(1)).getValid(contextStr, contextStr);
    }

    @Test
    public void isValidInputNullAllowedPassthrough() throws Exception {
        boolean isValid = uit.isValidInput(contextStr, contextStr, testValidatorType, testMaximumLength, true);
        assertTrue(isValid);

        StringValidationRule ruleMock = stringRuleConstruction.constructed().get(0);
        verify(ruleMock, times(1)).addWhitelistPattern(TEST_PATTERN);
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(0)).setAllowNull(false);
        verify(ruleMock, times(1)).setMaximumLength(testMaximumLength);
        verify(ruleMock, times(1)).setCanonicalize(true);
        verify(ruleMock, times(1)).getValid(contextStr, contextStr);
    }

    @Test
    public void isValidInputValidationExceptionReturnsFalse() throws Exception {
        throwValidationEx = true;

        boolean result = uit.isValidInput(contextStr, contextStr, testValidatorType, testMaximumLength, true);
        assertFalse(result);

        StringValidationRule ruleMock = stringRuleConstruction.constructed().get(0);
        verify(ruleMock, times(1)).addWhitelistPattern(TEST_PATTERN);
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(0)).setAllowNull(false);
        verify(ruleMock, times(1)).setMaximumLength(testMaximumLength);
        verify(ruleMock, times(1)).setCanonicalize(true);
        verify(ruleMock, times(1)).getValid(contextStr, contextStr);
    }

    @Test
    public void isValidInputValidationExceptionErrorListReturnsFalse() throws Exception {
        throwValidationEx = true;
        ValidationErrorList errorList = spy(new ValidationErrorList());

        boolean result = uit.isValidInput(contextStr, contextStr, testValidatorType, testMaximumLength, true, errorList);
        assertFalse(result);
        assertEquals(1, errorList.size());
        assertEquals(validationEx, errorList.getError(contextStr));
        verify(errorList, times(1)).addError(contextStr, validationEx);

        StringValidationRule ruleMock = stringRuleConstruction.constructed().get(0);
        verify(ruleMock, times(1)).addWhitelistPattern(TEST_PATTERN);
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(0)).setAllowNull(false);
        verify(ruleMock, times(1)).setMaximumLength(testMaximumLength);
        verify(ruleMock, times(1)).setCanonicalize(true);
        verify(ruleMock, times(1)).getValid(contextStr, contextStr);
    }

    @Test
    public void canonicalizeSettingPassedThrough() throws Exception {
        String safeValue = uit.getValidInput(contextStr, contextStr, testValidatorType, testMaximumLength, false, false);
        assertEquals(validatorResultString, safeValue);

        StringValidationRule ruleMock = stringRuleConstruction.constructed().get(0);
        verify(ruleMock, times(1)).addWhitelistPattern(TEST_PATTERN);
        verify(ruleMock, times(0)).setAllowNull(true);
        verify(ruleMock, times(1)).setAllowNull(false);
        verify(ruleMock, times(1)).setMaximumLength(testMaximumLength);
        verify(ruleMock, times(1)).setCanonicalize(false);
        verify(ruleMock, times(1)).getValid(contextStr, contextStr);
    }
}
