/**
 * OWASP Enterprise Security API (ESAPI)
 *
 * This file is part of the Open Web Application Security Project (OWASP)
 * Enterprise Security API (ESAPI) project. For details, please see
 *  <a href="http://www.owasp.org/index.php/ESAPI">http://www.owasp.org/index.php/ESAPI</a>.
 *
 * Copyright (c) 2007 - The OWASP Foundation
 *
 * The ESAPI is published by OWASP under the BSD license. You should read and accept the
 * LICENSE before you use, modify, and/or redistribute this software.
 *
 * @created 2018
 */
package org.owasp.esapi.logging.slf4j;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mockConstruction;

import java.lang.reflect.Method;
import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.mockito.MockedConstruction;
import org.owasp.esapi.Logger;
import org.owasp.esapi.logging.appender.LogAppender;
import org.owasp.esapi.logging.appender.LogPrefixAppender;
import org.owasp.esapi.logging.cleaning.CodecLogScrubber;
import org.owasp.esapi.logging.cleaning.CompositeLogScrubber;
import org.owasp.esapi.logging.cleaning.LogScrubber;
import org.owasp.esapi.logging.cleaning.NewlineLogScrubber;

public class Slf4JLogFactoryTest {

    @BeforeAll
    public static void initClass() {
        // Trigger Slf4JLogFactory static initialization before MockedConstruction intercepts constructors
        new Slf4JLogFactory();
    }

    @Test
    public void testCreateLoggerByString() {
        Logger logger = new Slf4JLogFactory().getLogger("test");
        assertTrue(logger instanceof Slf4JLogger);
    }

    @Test
    public void testCreateLoggerByClass() {
        Logger logger = new Slf4JLogFactory().getLogger(Slf4JLogBridgeImplTest.class);
        assertTrue(logger instanceof Slf4JLogger);
    }

    @Test
    public void checkScrubberWithEncoding() {
        try (MockedConstruction<CompositeLogScrubber> scrubberMock = mockConstruction(CompositeLogScrubber.class,
                (mock, ctx) -> {
                    @SuppressWarnings("unchecked")
                    List<LogScrubber> scrubbers = (List<LogScrubber>) ctx.arguments().get(0);
                    assertEquals(2, scrubbers.size());
                    assertTrue(scrubbers.get(0) instanceof NewlineLogScrubber);
                    assertTrue(scrubbers.get(1) instanceof CodecLogScrubber);
                })) {
            LogScrubber result = Slf4JLogFactory.createLogScrubber(true);
            assertEquals(1, scrubberMock.constructed().size());
            assertSame(scrubberMock.constructed().get(0), result);
        }
    }

    @Test
    public void checkScrubberWithoutEncoding() {
        try (MockedConstruction<CompositeLogScrubber> scrubberMock = mockConstruction(CompositeLogScrubber.class,
                (mock, ctx) -> {
                    @SuppressWarnings("unchecked")
                    List<LogScrubber> scrubbers = (List<LogScrubber>) ctx.arguments().get(0);
                    assertEquals(1, scrubbers.size());
                    assertTrue(scrubbers.get(0) instanceof NewlineLogScrubber);
                })) {
            LogScrubber result = Slf4JLogFactory.createLogScrubber(false);
            assertEquals(1, scrubberMock.constructed().size());
            assertSame(scrubberMock.constructed().get(0), result);
        }
    }

    /**
     * At this time there are no special considerations or handling for the appender
     * creation in this scope. It is expected that the arguments to the internal
     * creation method are passed directly to the constructor of the
     * LogPrefixAppender with no mutation or additional validation.
     */
    @Test
    public void checkPassthroughAppenderConstruct(TestInfo testInfo) {
        String methodName = testInfo.getTestMethod().map(Method::getName).orElse("unknown");

        try (MockedConstruction<LogPrefixAppender> appenderMock = mockConstruction(LogPrefixAppender.class,
                (mock, ctx) -> {
                    List<?> args = ctx.arguments();
                    assertEquals(5, args.size());
                    assertTrue((Boolean) args.get(0));
                    assertTrue((Boolean) args.get(1));
                    assertFalse((Boolean) args.get(2));
                    assertTrue((Boolean) args.get(3));
                    assertEquals(methodName, args.get(4));
                })) {
            LogAppender appender = Slf4JLogFactory.createLogAppender(true, true, false, true, methodName);
            assertEquals(1, appenderMock.constructed().size());
            assertSame(appenderMock.constructed().get(0), appender);
        }
    }
}
