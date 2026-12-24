package org.owasp.esapi.reference.validation;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Method;
import java.text.DateFormat;
import java.util.Locale;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentMatchers;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;
import org.owasp.esapi.Encoder;
import org.owasp.esapi.SecurityConfiguration;
import org.owasp.esapi.util.ObjFactory;

@ExtendWith(MockitoExtension.class)
public class DateValidationRuleDateLeniencyTest {

    private String testName;
    private Encoder mockEncoder;
    private DateFormat testFormat = DateFormat.getDateInstance(DateFormat.MEDIUM, Locale.US);
    private DateValidationRule uit;
    @Mock
    private SecurityConfiguration mockSecConfig;

    private MockedStatic<ObjFactory> mockedObjFactory;

    @BeforeEach
    public void configureStaticContexts(TestInfo testInfo) {
        testName = testInfo.getTestMethod().map(Method::getName).orElse("unknown");

        mockedObjFactory = Mockito.mockStatic(ObjFactory.class);
        mockedObjFactory.when(() ->
        ObjFactory.<SecurityConfiguration>make(
                ArgumentMatchers.anyString(),
                ArgumentMatchers.eq("SecurityConfiguration")))
        .thenReturn(mockSecConfig);

        mockEncoder = Mockito.mock(Encoder.class);
        testFormat = Mockito.spy(testFormat);
    }

    @AfterEach
    public void closeStaticMock() {
        if (mockedObjFactory != null) {
            mockedObjFactory.close();
        }
    }

    @Test
    public void testSetDateFormatLenientTrueFromCtr() {
        Mockito.when(mockSecConfig.getLenientDatesAccepted()).thenReturn(true);

        testFormat.setLenient(false);
        Mockito.reset(testFormat);

        uit = new DateValidationRule(testName, mockEncoder, testFormat);

        assertTrue(testFormat.isLenient());

        Mockito.verify(mockSecConfig, Mockito.times(1)).getLenientDatesAccepted();
        Mockito.verify(testFormat, Mockito.times(1)).setLenient(true);
        Mockito.verify(testFormat, Mockito.times(0)).setLenient(false);

        mockedObjFactory.verify(() ->
        ObjFactory.<SecurityConfiguration>make(
                ArgumentMatchers.anyString(),
                ArgumentMatchers.eq("SecurityConfiguration")),
        Mockito.times(1));
        mockedObjFactory.verifyNoMoreInteractions();
        Mockito.verifyNoMoreInteractions(ObjFactory.class);
    }

    @Test
    public void testSetDateFormatLenientFalseFromCtr() {
        Mockito.when(mockSecConfig.getLenientDatesAccepted()).thenReturn(false);

        testFormat.setLenient(true);
        Mockito.reset(testFormat);

        uit = new DateValidationRule(testName, mockEncoder, testFormat);

        assertFalse(testFormat.isLenient());

        Mockito.verify(mockSecConfig, Mockito.times(1)).getLenientDatesAccepted();
        Mockito.verify(testFormat, Mockito.times(0)).setLenient(true);
        Mockito.verify(testFormat, Mockito.times(1)).setLenient(false);

        mockedObjFactory.verify(() ->
        ObjFactory.<SecurityConfiguration>make(
                ArgumentMatchers.anyString(),
                ArgumentMatchers.eq("SecurityConfiguration")),
        Mockito.times(1));
        mockedObjFactory.verifyNoMoreInteractions();
        Mockito.verifyNoMoreInteractions(ObjFactory.class);
    }

    @Test
    public void testSetDateFormatLenientFalseFromSetter() {
        Mockito.when(mockSecConfig.getLenientDatesAccepted()).thenReturn(false);

        uit = new DateValidationRule(testName, mockEncoder, testFormat);

        //Configuration is lenient=false
        testFormat.setLenient(true);
        Mockito.reset(testFormat, mockSecConfig);
        assertTrue(testFormat.isLenient());

        Mockito.when(mockSecConfig.getLenientDatesAccepted()).thenReturn(false);

        uit.setDateFormat(testFormat);

        assertFalse(testFormat.isLenient());

        Mockito.verify(mockSecConfig, Mockito.times(1)).getLenientDatesAccepted();
        Mockito.verify(testFormat, Mockito.times(0)).setLenient(true);
        Mockito.verify(testFormat, Mockito.times(1)).setLenient(false);

        mockedObjFactory.verify(() ->
        ObjFactory.<SecurityConfiguration>make(
                ArgumentMatchers.anyString(),
                ArgumentMatchers.eq("SecurityConfiguration")),
        Mockito.times(2));
        mockedObjFactory.verifyNoMoreInteractions();
        Mockito.verifyNoMoreInteractions(ObjFactory.class);
    }

    @Test
    public void testSetDateFormatLenientTrueFromSetter() {
        Mockito.when(mockSecConfig.getLenientDatesAccepted()).thenReturn(true);

        uit = new DateValidationRule(testName, mockEncoder, testFormat);

        //Configuration is lenient=true
        testFormat.setLenient(false);
        Mockito.reset(testFormat, mockSecConfig);
        assertFalse(testFormat.isLenient());

        Mockito.when(mockSecConfig.getLenientDatesAccepted()).thenReturn(true);

        uit.setDateFormat(testFormat);

        assertTrue(testFormat.isLenient());

        Mockito.verify(mockSecConfig, Mockito.times(1)).getLenientDatesAccepted();
        Mockito.verify(testFormat, Mockito.times(1)).setLenient(true);
        Mockito.verify(testFormat, Mockito.times(0)).setLenient(false);

        mockedObjFactory.verify(() ->
        ObjFactory.<SecurityConfiguration>make(
                ArgumentMatchers.anyString(),
                ArgumentMatchers.eq("SecurityConfiguration")),
        Mockito.times(2));
        mockedObjFactory.verifyNoMoreInteractions();
        Mockito.verifyNoMoreInteractions(ObjFactory.class);
    }
}
