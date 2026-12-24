package org.owasp.esapi.reference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isA;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

import java.lang.reflect.Method;
import java.text.DateFormat;
import java.util.Collections;
import java.util.Date;
import java.util.Locale;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.mockito.MockedConstruction;
import org.owasp.esapi.Encoder;
import org.owasp.esapi.ValidationErrorList;
import org.owasp.esapi.errors.IntrusionException;
import org.owasp.esapi.errors.ValidationException;
import org.owasp.esapi.reference.validation.DateValidationRule;

/**
 * This class contains a subsection of tests of the DefaultValidator class
 * SPECIFIC TO THE DATE VALIDATION API.
 */
public class DefaultValidaterDateAPITest {
    private final String dateString = "Input Does not matter in this context";

    private ValidationException validationEx;
    private final Date testDate = new Date();
    private String contextStr;
    private Encoder mockEncoder;
    private final DateFormat testFormat = DateFormat.getDateInstance(DateFormat.MEDIUM, Locale.US);
    private ValidationErrorList errors;
    private boolean simulateError;

    private MockedConstruction<DateValidationRule> dateRuleConstruction;
    private MockedConstruction<ValidationErrorList> errorListConstruction;

    private DefaultValidator uit;
    @BeforeEach
    public void setup(TestInfo testInfo) {
        contextStr = testInfo.getTestMethod().map(Method::getName).orElse("unknown");
        simulateError = false;

        validationEx = new ValidationException(contextStr, contextStr);
        mockEncoder = mock(Encoder.class);
        uit = new DefaultValidator(mockEncoder);

        errors = spy(new ValidationErrorList());

        dateRuleConstruction = mockConstruction(DateValidationRule.class, (mock, ctx) -> {
            assertSame(mockEncoder, ctx.arguments().get(1));
            assertSame(testFormat, ctx.arguments().get(2));
            doReturn(testDate).when(mock).sanitize(eq(contextStr), eq(dateString), isA(ValidationErrorList.class));
        });

        errorListConstruction = mockConstruction(ValidationErrorList.class, (mock, ctx) -> {
            if (simulateError) {
                doReturn(false).when(mock).isEmpty();
                doReturn(Collections.singletonList(validationEx)).when(mock).errors();
            } else {
                doReturn(true).when(mock).isEmpty();
            }
        });
    }

    @AfterEach
    public void tearDown() {
        try {
            if (!dateRuleConstruction.constructed().isEmpty()) {
                DateValidationRule ruleMock = dateRuleConstruction.constructed().get(0);
                ValidationErrorList activeErrors = errorListConstruction.constructed().isEmpty()
                        ? errors
                        : errorListConstruction.constructed().get(0);
                verifyNoMoreInteractions(ruleMock, activeErrors);
            }
        } finally {
            if (dateRuleConstruction != null) {
                dateRuleConstruction.close();
            }
            if (errorListConstruction != null) {
                errorListConstruction.close();
            }
        }
    }

    @Test
    public void testIsValidDate() {
        boolean isValid = uit.isValidDate(contextStr, dateString, testFormat, true);
        assertTrue(isValid, "Mock is configured to return a valid date, return should be equally valid.");

        ValidationErrorList createdErrors = errorListConstruction.constructed().get(0);
        DateValidationRule ruleMock = dateRuleConstruction.constructed().get(0);

        verify(createdErrors, atLeastOnce()).isEmpty();
        verify(createdErrors, times(0)).errors();
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(1)).sanitize(eq(contextStr), eq(dateString), isA(ValidationErrorList.class));
    }

    @Test
    public void testIsValidDateErrorList() {
        boolean isValid = uit.isValidDate(contextStr, dateString, testFormat, true, errors);
        assertTrue(isValid, "Mock is configured to return a valid date, return should be equally valid.");

        DateValidationRule ruleMock = dateRuleConstruction.constructed().get(0);

        verify(errors, atLeastOnce()).isEmpty();
        verify(errors, times(0)).errors();
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(1)).sanitize(eq(contextStr), eq(dateString), eq(errors));
    }

    @Test
    public void testGetValidDate() throws IntrusionException, ValidationException {
        Date validDate = uit.getValidDate(contextStr, dateString, testFormat, true);
        assertEquals(testDate, validDate, "ValidDate should match the mock's configured return value");

        ValidationErrorList createdErrors = errorListConstruction.constructed().get(0);
        DateValidationRule ruleMock = dateRuleConstruction.constructed().get(0);

        verify(createdErrors, atLeastOnce()).isEmpty();
        verify(createdErrors, times(0)).errors();
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(1)).sanitize(eq(contextStr), eq(dateString), isA(ValidationErrorList.class));
    }

    @Test
    public void testGetValidDateErrorList() {
        Date validDate = uit.getValidDate(contextStr, dateString, testFormat, true, errors);
        assertEquals(testDate, validDate, "ValidDate should match the mock's configured return value");

        DateValidationRule ruleMock = dateRuleConstruction.constructed().get(0);

        verify(errors, atLeastOnce()).isEmpty();
        verify(errors, times(0)).errors();
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(1)).sanitize(eq(contextStr), eq(dateString), eq(errors));
    }

    @Test
    public void testIsValidDateOnValidationError() {
        simulateError = true;

        boolean isValid = uit.isValidDate(contextStr, dateString, testFormat, true);
        assertFalse(isValid, "On ValidationException input should be invalid");

        ValidationErrorList createdErrors = errorListConstruction.constructed().get(0);
        DateValidationRule ruleMock = dateRuleConstruction.constructed().get(0);

        verify(createdErrors, atLeastOnce()).isEmpty();
        verify(createdErrors, times(1)).errors();
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(1)).sanitize(eq(contextStr), eq(dateString), isA(ValidationErrorList.class));
    }

    @Test
    public void testIsValidDateErrorListOnValidationError() {
        doReturn(false).when(errors).isEmpty();
        doReturn(Collections.singletonList(validationEx)).when(errors).errors();

        boolean isValid = uit.isValidDate(contextStr, dateString, testFormat, true, errors);
        assertFalse(isValid, "On ValidationException input should be invalid");

        DateValidationRule ruleMock = dateRuleConstruction.constructed().get(0);

        verify(errors, times(2)).isEmpty();
        verify(errors, times(0)).errors();
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(1)).sanitize(eq(contextStr), eq(dateString), eq(errors));
    }

    @Test
    public void testGetValidDateOnValidationError() {
        simulateError = true;

        ValidationException thrown = assertThrows(ValidationException.class,
                () -> uit.getValidDate(contextStr, dateString, testFormat, true));
        assertSame(validationEx, thrown);

        ValidationErrorList createdErrors = errorListConstruction.constructed().get(0);
        DateValidationRule ruleMock = dateRuleConstruction.constructed().get(0);

        verify(createdErrors, atLeastOnce()).isEmpty();
        verify(createdErrors, times(1)).errors();
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(1)).sanitize(eq(contextStr), eq(dateString), isA(ValidationErrorList.class));
    }

    @Test
    public void testGetValidDateErrorListOnValidationError() {
        doReturn(false).when(errors).isEmpty();
        doReturn(Collections.singletonList(validationEx)).when(errors).errors();

        Date validDate = uit.getValidDate(contextStr, dateString, testFormat, true, errors);
        assertNull(validDate);

        DateValidationRule ruleMock = dateRuleConstruction.constructed().get(0);

        verify(errors, atLeastOnce()).isEmpty();
        verify(errors, times(0)).errors();
        verify(ruleMock, times(1)).setAllowNull(true);
        verify(ruleMock, times(1)).sanitize(eq(contextStr), eq(dateString), isA(ValidationErrorList.class));
    }
}
