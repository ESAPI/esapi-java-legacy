package org.owasp.esapi.logging.appender;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.lang.reflect.Method;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.mockito.MockedConstruction;
import org.owasp.esapi.Logger;
import org.owasp.esapi.Logger.EventType;

public class LogPrefixAppenderTest {
    private static final String EMPTY_RESULT = "   ";
    private static final String ETL_RESULT = "EVENT_TYPE";
    private static final String CIS_RESULT = "CLIENT_INFO";
    private static final String UIS_RESULT = "USER_INFO";
    private static final String SIS_RESULT = "SERVER_INFO";

    private String methodName;
    private String testLoggerName;
    private String testLogMessage;
    private String testApplicationName;
    private final EventType testEventType = Logger.EVENT_UNSPECIFIED;

    @BeforeEach
    public void setUp(TestInfo testInfo) {
        methodName = testInfo.getTestMethod().map(Method::getName).orElse("unknown");
        testLoggerName = methodName + "-LOGGER";
        testLogMessage = methodName + "-MESSAGE";
        testApplicationName = methodName + "-APPLICATION_NAME";
    }

    @Test
    public void testCtrArgTruePassthroughToDelegates() {
        try (
            MockedConstruction<EventTypeLogSupplier> etlsMock = mockConstruction(EventTypeLogSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(ETL_RESULT));
            MockedConstruction<UserInfoSupplier> uisMock = mockConstruction(UserInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(UIS_RESULT));
            MockedConstruction<ClientInfoSupplier> cisMock = mockConstruction(ClientInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(CIS_RESULT));
            MockedConstruction<ServerInfoSupplier> sisMock = mockConstruction(ServerInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(SIS_RESULT))
        ) {
            LogPrefixAppender lpa = new LogPrefixAppender(true, true, true, true, testApplicationName);
            lpa.appendTo(testLoggerName, testEventType, testLogMessage);

            UserInfoSupplier uis = uisMock.constructed().get(0);
            ClientInfoSupplier cis = cisMock.constructed().get(0);
            ServerInfoSupplier sis = sisMock.constructed().get(0);

            verify(uis, times(1)).setLogUserInfo(true);
            verify(cis, times(1)).setLogClientInfo(true);
            verify(sis, times(1)).setLogServerIp(true);
            verify(sis, times(1)).setLogApplicationName(true, testApplicationName);
        }
    }

    @Test
    public void testCtrArgFalsePassthroughToDelegates() {
        try (
            MockedConstruction<EventTypeLogSupplier> etlsMock = mockConstruction(EventTypeLogSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(ETL_RESULT));
            MockedConstruction<UserInfoSupplier> uisMock = mockConstruction(UserInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(UIS_RESULT));
            MockedConstruction<ClientInfoSupplier> cisMock = mockConstruction(ClientInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(CIS_RESULT));
            MockedConstruction<ServerInfoSupplier> sisMock = mockConstruction(ServerInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(SIS_RESULT))
        ) {
            LogPrefixAppender lpa = new LogPrefixAppender(false, false, false, false, null);
            lpa.appendTo(testLoggerName, testEventType, testLogMessage);

            UserInfoSupplier uis = uisMock.constructed().get(0);
            ClientInfoSupplier cis = cisMock.constructed().get(0);
            ServerInfoSupplier sis = sisMock.constructed().get(0);

            verify(uis, times(1)).setLogUserInfo(false);
            verify(cis, times(1)).setLogClientInfo(false);
            verify(sis, times(1)).setLogServerIp(false);
            verify(sis, times(1)).setLogApplicationName(false, null);
        }
    }

    @Test
    public void testDelegateCtrArgs() {
        try (
            MockedConstruction<EventTypeLogSupplier> etlsMock = mockConstruction(EventTypeLogSupplier.class,
                (mock, ctx) -> {
                    when(mock.get()).thenReturn(ETL_RESULT);
                    List<?> args = ctx.arguments();
                    assertEquals(1, args.size());
                    assertEquals(testEventType, args.get(0));
                });
            MockedConstruction<UserInfoSupplier> uisMock = mockConstruction(UserInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(UIS_RESULT));
            MockedConstruction<ClientInfoSupplier> cisMock = mockConstruction(ClientInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(CIS_RESULT));
            MockedConstruction<ServerInfoSupplier> sisMock = mockConstruction(ServerInfoSupplier.class,
                (mock, ctx) -> {
                    when(mock.get()).thenReturn(SIS_RESULT);
                    List<?> args = ctx.arguments();
                    assertEquals(1, args.size());
                    assertEquals(testLoggerName, args.get(0));
                })
        ) {
            LogPrefixAppender lpa = new LogPrefixAppender(true, true, true, true, testApplicationName);
            lpa.appendTo(testLoggerName, testEventType, testLogMessage);

            assertEquals(1, etlsMock.constructed().size());
            assertEquals(1, uisMock.constructed().size());
            assertEquals(1, cisMock.constructed().size());
            assertEquals(1, sisMock.constructed().size());
        }
    }


    @Test
    public void testLogContentWhenClientInfoEmpty() {
        runTest(ETL_RESULT, UIS_RESULT, EMPTY_RESULT, SIS_RESULT, "[EVENT_TYPE USER_INFO -> SERVER_INFO]");
    }

    @Test
    public void testLogContentWhenUserInfoEmpty() {
        runTest(ETL_RESULT, EMPTY_RESULT, CIS_RESULT, SIS_RESULT, "[EVENT_TYPE CLIENT_INFO -> SERVER_INFO]");
    }

    @Test
    public void testLogContentWhenClientInfoEmptyAndServerInfoEmpty() {
        runTest(ETL_RESULT, UIS_RESULT, EMPTY_RESULT, EMPTY_RESULT, "[EVENT_TYPE USER_INFO]");
    }

    @Test
    public void testLogContentWhenUserInfoEmptyAndServerInfoEmpty() {
        runTest(ETL_RESULT, EMPTY_RESULT, CIS_RESULT, EMPTY_RESULT, "[EVENT_TYPE CLIENT_INFO]");
    }

    @Test
    public void testLogContentWhenUserInfoAndClientInfoEmpty() {
        runTest(ETL_RESULT, EMPTY_RESULT, EMPTY_RESULT, SIS_RESULT, "[EVENT_TYPE -> SERVER_INFO]");
    }

    @Test
    public void testLogContentWhenServerInfoEmpty() {
        runTest(ETL_RESULT, UIS_RESULT, CIS_RESULT, EMPTY_RESULT, "[EVENT_TYPE USER_INFO:CLIENT_INFO]");
    }

    @Test
    public void testLogContentWhenUserInfoEmptyAndClientInfoEmptyAndServerInfoEmpty() {
        runTest(ETL_RESULT, EMPTY_RESULT, EMPTY_RESULT, EMPTY_RESULT, "[EVENT_TYPE]");
    }

    private void runTest(String typeResult, String userResult, String clientResult, String serverResult, String exResult) {
        try (
            MockedConstruction<EventTypeLogSupplier> etlsMock = mockConstruction(EventTypeLogSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(typeResult));
            MockedConstruction<UserInfoSupplier> uisMock = mockConstruction(UserInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(userResult));
            MockedConstruction<ClientInfoSupplier> cisMock = mockConstruction(ClientInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(clientResult));
            MockedConstruction<ServerInfoSupplier> sisMock = mockConstruction(ServerInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(serverResult))
        ) {
            LogPrefixAppender lpa = new LogPrefixAppender(false, false, false, false, null);
            String result = lpa.appendTo(testLoggerName, testEventType, testLogMessage);

            assertEquals(exResult + " " + methodName + "-MESSAGE", result);
        }
    }

    @Test
    public void testLogContentWhenServerInfoEmptyAndIgnoreLogPrefix() {
        runTestWithLogPrefixIgnore(ETL_RESULT, UIS_RESULT, CIS_RESULT, EMPTY_RESULT, false, "[ USER_INFO:CLIENT_INFO]");
    }

    @Test
    public void testLogContentWhenUserInfoEmptyAndServerInfoEmptyAndIgnoreLogPrefix() {
        runTestWithLogPrefixIgnore(ETL_RESULT, EMPTY_RESULT, CIS_RESULT, EMPTY_RESULT, false, "[ CLIENT_INFO]");
    }

    @Test
    public void testLogContentWhenUserInfoEmptyAndClientInfoEmptyAndIgnoreLogPrefix() {
        runTestWithLogPrefixIgnore(ETL_RESULT, EMPTY_RESULT, EMPTY_RESULT, SIS_RESULT, false, "[ -> SERVER_INFO]");
    }

    @Test
    public void testLogContentWhenClientInfoEmptyAndServerInfoEmptyAndIgnoreLogPrefix() {
        runTestWithLogPrefixIgnore(ETL_RESULT, UIS_RESULT, EMPTY_RESULT, EMPTY_RESULT, false, "[ USER_INFO]");
    }

    @Test
    public void testLogContentWhenUserInfoEmptyAndClientInfoEmptyAndServerInfoEmptyAndIgnoreLogPrefix() {
        runTestWithLogPrefixIgnore(ETL_RESULT, EMPTY_RESULT, EMPTY_RESULT, EMPTY_RESULT, false, "");
    }

    private void runTestWithLogPrefixIgnore(String typeResult, String userResult, String clientResult, String serverResult, boolean logPrefix, String exResult) {
        try (
            MockedConstruction<EventTypeLogSupplier> etlsMock = mockConstruction(EventTypeLogSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(typeResult));
            MockedConstruction<UserInfoSupplier> uisMock = mockConstruction(UserInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(userResult));
            MockedConstruction<ClientInfoSupplier> cisMock = mockConstruction(ClientInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(clientResult));
            MockedConstruction<ServerInfoSupplier> sisMock = mockConstruction(ServerInfoSupplier.class,
                (mock, ctx) -> when(mock.get()).thenReturn(serverResult))
        ) {
            LogPrefixAppender lpa = new LogPrefixAppender(false, false, false, false, null, logPrefix);
            String result = lpa.appendTo(testLoggerName, testEventType, testLogMessage);

            verify(etlsMock.constructed().get(0), times(1)).setLogEventType(logPrefix);
            verify(sisMock.constructed().get(0), times(1)).setLogLogName(logPrefix);

            if (exResult.isEmpty()) {
                assertEquals(methodName + "-MESSAGE", result);
            } else {
                assertEquals(exResult + " " + methodName + "-MESSAGE", result);
            }
        }
    }
}
