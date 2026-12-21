package org.owasp.esapi.logging.appender;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

import java.lang.reflect.Method;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.mockito.MockedStatic;
import org.owasp.esapi.Authenticator;
import org.owasp.esapi.ESAPI;
import org.owasp.esapi.Randomizer;
import org.owasp.esapi.User;

public class ClientInfoSupplierTest {
    private static final String ESAPI_SESSION_ATTR = "ESAPI_SESSION";

    private MockedStatic<ESAPI> esapiStatic;
    private HttpServletRequest mockRequest;
    private HttpSession mockSession;
    private Authenticator mockAuth;
    private Randomizer mockRand;
    private User mockUser;
    private String methodName;

    @BeforeEach
    public void before(TestInfo testInfo) {
        methodName = testInfo.getTestMethod().map(Method::getName).orElse("unknown");

        mockAuth = mock(Authenticator.class);
        mockRand = mock(Randomizer.class);
        mockRequest = mock(HttpServletRequest.class);
        mockSession = mock(HttpSession.class);
        mockUser = mock(User.class);

        esapiStatic = mockStatic(ESAPI.class);
        esapiStatic.when(ESAPI::currentRequest).thenReturn(mockRequest);
        esapiStatic.when(ESAPI::authenticator).thenReturn(mockAuth);
        esapiStatic.when(ESAPI::randomizer).thenReturn(mockRand);

        when(mockRequest.getSession(false)).thenReturn(mockSession);
        when(mockSession.getAttribute(ESAPI_SESSION_ATTR)).thenReturn(methodName + "-SESSION");
        when(mockRand.getRandomInteger(anyInt(), anyInt())).thenReturn(55555);
        when(mockUser.getLastHostAddress()).thenReturn(methodName + "-HOST_ADDR");
        when(mockAuth.getCurrentUser()).thenReturn(mockUser);
    }

    @AfterEach
    public void after() {
        if (esapiStatic != null) {
            esapiStatic.close();
        }
    }

    @Test
    public void testHappyPath() {
        ClientInfoSupplier cis = new ClientInfoSupplier();
        cis.setLogClientInfo(true);
        String result = cis.get();

        assertEquals(methodName + "-SESSION@" + methodName + "-HOST_ADDR", result);

        verify(mockAuth, times(1)).getCurrentUser();
        verify(mockRequest, times(1)).getSession(false);
        verify(mockSession, times(1)).getAttribute(ESAPI_SESSION_ATTR);
        verify(mockUser, times(1)).getLastHostAddress();

        verifyNoMoreInteractions(mockAuth, mockRand, mockRequest, mockSession, mockUser);
    }

    @Test
    public void testLogUserOff() {
        ClientInfoSupplier cis = new ClientInfoSupplier();
        cis.setLogClientInfo(false);
        String result = cis.get();

        assertTrue(result.isEmpty());

        verifyNoMoreInteractions(mockAuth, mockRand, mockRequest, mockSession, mockUser);
    }

    @Test
    public void testLogUserNull() {
        when(mockAuth.getCurrentUser()).thenReturn(null);
        ClientInfoSupplier cis = new ClientInfoSupplier();
        cis.setLogClientInfo(true);
        String result = cis.get();

        assertEquals(methodName + "-SESSION@#UNKNOWN_HOST#", result);

        verify(mockAuth, times(1)).getCurrentUser();
        verify(mockRequest, times(1)).getSession(false);
        verify(mockSession, times(1)).getAttribute(ESAPI_SESSION_ATTR);

        verifyNoMoreInteractions(mockAuth, mockRand, mockRequest, mockSession, mockUser);
    }

    @Test
    public void testNullRequest() {
        esapiStatic.when(ESAPI::currentRequest).thenReturn(null);
        ClientInfoSupplier cis = new ClientInfoSupplier();
        cis.setLogClientInfo(true);
        String result = cis.get();

        // sid is empty when request is null
        assertEquals("@" + methodName + "-HOST_ADDR", result);

        verify(mockAuth, times(1)).getCurrentUser();
        verify(mockUser, times(1)).getLastHostAddress();

        verifyNoMoreInteractions(mockAuth, mockRand, mockRequest, mockSession, mockUser);
    }

    @Test
    public void testNullSession() {
        when(mockRequest.getSession(false)).thenReturn(null);
        ClientInfoSupplier cis = new ClientInfoSupplier();
        cis.setLogClientInfo(true);
        String result = cis.get();

        // sid is empty when session is null
        assertEquals("@" + methodName + "-HOST_ADDR", result);

        verify(mockAuth, times(1)).getCurrentUser();
        verify(mockRequest, times(1)).getSession(false);
        verify(mockUser, times(1)).getLastHostAddress();

        verifyNoMoreInteractions(mockAuth, mockRand, mockRequest, mockSession, mockUser);
    }

    @Test
    public void testNullEsapiSession() {
        when(mockSession.getAttribute(ESAPI_SESSION_ATTR)).thenReturn(null);
        ClientInfoSupplier cis = new ClientInfoSupplier();
        cis.setLogClientInfo(true);
        String result = cis.get();

        // sid is generated when ESAPI_SESSION attribute is null
        assertEquals("55555@" + methodName + "-HOST_ADDR", result);

        verify(mockAuth, times(1)).getCurrentUser();
        verify(mockRequest, times(1)).getSession(false);
        verify(mockSession, times(1)).getAttribute(ESAPI_SESSION_ATTR);
        verify(mockSession, times(1)).setAttribute(ESAPI_SESSION_ATTR, "" + 55555);
        verify(mockRand, times(1)).getRandomInteger(anyInt(), anyInt());
        verify(mockUser, times(1)).getLastHostAddress();

        verifyNoMoreInteractions(mockAuth, mockRand, mockRequest, mockSession, mockUser);
    }
}
