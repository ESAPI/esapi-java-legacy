package org.owasp.esapi.reference.validation;

import java.text.DateFormat;
import java.util.Locale;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TestName;
import org.junit.runner.RunWith;
import org.mockito.ArgumentMatchers;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.internal.verification.VerificationModeFactory;
import org.mockito.junit.MockitoJUnitRunner;
import org.owasp.esapi.Encoder;
import org.owasp.esapi.SecurityConfiguration;
import org.owasp.esapi.util.ObjFactory;

@RunWith(MockitoJUnitRunner.class)
public class DateValidationRulePowerMockTest {

    @Rule
    public TestName testName = new TestName();
    private Encoder mockEncoder;
    private DateFormat testFormat = DateFormat.getDateInstance(DateFormat.MEDIUM, Locale.US);
    private DateValidationRule uit;
    @Mock
    private SecurityConfiguration mockSecConfig;

    private MockedStatic<ObjFactory> mockedObjFactory;

    @Before
    public void configureStaticContexts() {
        mockedObjFactory = Mockito.mockStatic(ObjFactory.class);
        mockedObjFactory.when(() ->
        ObjFactory.<SecurityConfiguration>make(
                ArgumentMatchers.anyString(),
                ArgumentMatchers.eq("SecurityConfiguration")))
        .thenReturn(mockSecConfig);

        mockEncoder = Mockito.mock(Encoder.class);
        testFormat = Mockito.spy(testFormat);
    }

    @After
    public void closeStaticMock() {
        mockedObjFactory.close();
    }
    @Test
    public void testSetDateFormatLenientTrueFromCtr() {
        Mockito.when(mockSecConfig.getLenientDatesAccepted()).thenReturn(true);

        testFormat.setLenient(false);
        Mockito.reset(testFormat);

        uit = new DateValidationRule(testName.getMethodName(), mockEncoder, testFormat);

        Assert.assertTrue(testFormat.isLenient());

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

        uit = new DateValidationRule(testName.getMethodName(), mockEncoder, testFormat);

        Assert.assertFalse(testFormat.isLenient());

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

        uit = new DateValidationRule(testName.getMethodName(), mockEncoder, testFormat);

        //Configuration is lenient=false
        testFormat.setLenient(true);
        Mockito.reset(testFormat, mockSecConfig);
        Assert.assertTrue(testFormat.isLenient());

        Mockito.when(mockSecConfig.getLenientDatesAccepted()).thenReturn(false);

        uit.setDateFormat(testFormat);

        Assert.assertFalse(testFormat.isLenient());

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

        uit = new DateValidationRule(testName.getMethodName(), mockEncoder, testFormat);

        //Configuration is lenient=true
        testFormat.setLenient(false);
        Mockito.reset(testFormat, mockSecConfig);
        Assert.assertFalse(testFormat.isLenient());

        Mockito.when(mockSecConfig.getLenientDatesAccepted()).thenReturn(true);

        uit.setDateFormat(testFormat);

        Assert.assertTrue(testFormat.isLenient());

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
