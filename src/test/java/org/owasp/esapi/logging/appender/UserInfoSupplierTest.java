package org.owasp.esapi.logging.appender;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

import java.lang.reflect.Method;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.mockito.MockedStatic;
import org.owasp.esapi.Authenticator;
import org.owasp.esapi.ESAPI;
import org.owasp.esapi.User;

public class UserInfoSupplierTest {
    private MockedStatic<ESAPI> esapiStatic;
    private Authenticator mockAuth;
    private User mockUser;
    private String methodName;

    @BeforeEach
    public void before(TestInfo testInfo) {
        methodName = testInfo.getTestMethod().map(Method::getName).orElse("unknown");

        mockAuth = mock(Authenticator.class);
        mockUser = mock(User.class);

        esapiStatic = mockStatic(ESAPI.class);
        esapiStatic.when(ESAPI::authenticator).thenReturn(mockAuth);

        when(mockUser.getAccountName()).thenReturn(methodName + "-USER");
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
        UserInfoSupplier uis = new UserInfoSupplier();
        uis.setLogUserInfo(true);
        String result = uis.get();

        assertEquals(methodName + "-USER", result);

        verify(mockAuth, times(1)).getCurrentUser();
        verify(mockUser, times(1)).getAccountName();

        verifyNoMoreInteractions(mockAuth, mockUser);
    }

    @Test
    public void testLogUserOff() {
        UserInfoSupplier uis = new UserInfoSupplier();
        uis.setLogUserInfo(false);
        String result = uis.get();

        assertTrue(result.isEmpty());
        verify(mockAuth, times(1)).getCurrentUser();

        verifyNoMoreInteractions(mockAuth, mockUser);
    }

    @Test
    public void testLogUserNull() {
        when(mockAuth.getCurrentUser()).thenReturn(null);
        UserInfoSupplier uis = new UserInfoSupplier();
        uis.setLogUserInfo(true);
        String result = uis.get();

        assertEquals("#ANONYMOUS#", result);

        verify(mockAuth, times(1)).getCurrentUser();

        verifyNoMoreInteractions(mockAuth, mockUser);
    }
}
