package org.owasp.esapi.logging.appender;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

import java.lang.reflect.Method;

import javax.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.mockito.MockedStatic;
import org.owasp.esapi.ESAPI;

public class ServerInfoSupplierIgnoreLogNameTest {
    private MockedStatic<ESAPI> esapiStatic;
    private HttpServletRequest request;
    private String methodName;

    @BeforeEach
    public void buildStaticMocks(TestInfo testInfo) {
        methodName = testInfo.getTestMethod().map(Method::getName).orElse("unknown");
        request = mock(HttpServletRequest.class);
        esapiStatic = mockStatic(ESAPI.class);
    }

    @AfterEach
    public void closeStaticMocks() {
        if (esapiStatic != null) {
            esapiStatic.close();
        }
    }

    @Test
    public void verifyFullOutputIgnoreLogName() {
        esapiStatic.when(ESAPI::currentRequest).thenReturn(request);
        when(request.getLocalAddr()).thenReturn("LOCAL_ADDR");
        when(request.getLocalPort()).thenReturn(99999);

        ServerInfoSupplier sis = new ServerInfoSupplier(methodName);
        sis.setLogApplicationName(true, methodName + "-APPLICATION");
        sis.setLogServerIp(true);
        sis.setLogLogName(false);

        String result = sis.get();
        assertEquals("LOCAL_ADDR:99999/" + methodName + "-APPLICATION", result);
    }

    @Test
    public void verifyOutputNullRequestIgnoreLogName() {
        esapiStatic.when(ESAPI::currentRequest).thenReturn(null);
        ServerInfoSupplier sis = new ServerInfoSupplier(methodName);
        sis.setLogApplicationName(true, methodName + "-APPLICATION");
        sis.setLogServerIp(true);
        sis.setLogLogName(false);

        String result = sis.get();
        assertEquals("/" + methodName + "-APPLICATION", result);
    }

    @Test
    public void verifyOutputNoAppNameIgnoreLogName() {
        esapiStatic.when(ESAPI::currentRequest).thenReturn(request);
        when(request.getLocalAddr()).thenReturn("LOCAL_ADDR");
        when(request.getLocalPort()).thenReturn(99999);

        ServerInfoSupplier sis = new ServerInfoSupplier(methodName);
        sis.setLogApplicationName(false, null);
        sis.setLogServerIp(true);
        sis.setLogLogName(false);

        String result = sis.get();
        assertEquals("LOCAL_ADDR:99999", result);
    }

    @Test
    public void verifyOutputNullAppNameIgnoreLogName() {
        esapiStatic.when(ESAPI::currentRequest).thenReturn(request);
        when(request.getLocalAddr()).thenReturn("LOCAL_ADDR");
        when(request.getLocalPort()).thenReturn(99999);

        ServerInfoSupplier sis = new ServerInfoSupplier(methodName);
        sis.setLogApplicationName(true, null);
        sis.setLogServerIp(true);
        sis.setLogLogName(false);

        String result = sis.get();
        assertEquals("LOCAL_ADDR:99999/null", result);
    }

    @Test
    public void verifyOutputNoServerIpIgnoreLogName() {
        ServerInfoSupplier sis = new ServerInfoSupplier(methodName);
        sis.setLogApplicationName(true, methodName + "-APPLICATION");
        sis.setLogServerIp(false);
        sis.setLogLogName(false);

        String result = sis.get();
        assertEquals("/" + methodName + "-APPLICATION", result);
    }

    @Test
    public void verifyOutputNullRequestNoServerIpNullAppNameIgnoreLogName() {
        esapiStatic.when(ESAPI::currentRequest).thenReturn(null);
        ServerInfoSupplier sis = new ServerInfoSupplier(methodName);
        sis.setLogApplicationName(false, null);
        sis.setLogServerIp(false);
        sis.setLogLogName(false);

        String result = sis.get();
        assertEquals("", result);
    }
}

