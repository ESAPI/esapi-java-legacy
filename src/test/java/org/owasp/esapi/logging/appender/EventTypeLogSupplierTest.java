package org.owasp.esapi.logging.appender;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.owasp.esapi.Logger;
import org.owasp.esapi.Logger.EventType;

public class EventTypeLogSupplierTest {

    public static Stream<Arguments> assembleTests() {
        return Stream.of(
                Arguments.of(Logger.EVENT_FAILURE, Logger.EVENT_FAILURE.toString()),
                Arguments.of(Logger.EVENT_SUCCESS, Logger.EVENT_SUCCESS.toString()),
                Arguments.of(Logger.EVENT_UNSPECIFIED, Logger.EVENT_UNSPECIFIED.toString()),
                Arguments.of(Logger.SECURITY_AUDIT, Logger.SECURITY_AUDIT.toString()),
                Arguments.of(Logger.SECURITY_FAILURE, Logger.SECURITY_FAILURE.toString()),
                Arguments.of(Logger.SECURITY_SUCCESS, Logger.SECURITY_SUCCESS.toString()),
                Arguments.of(null, Logger.EVENT_UNSPECIFIED.toString())
        );
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @MethodSource("assembleTests")
    public void testEventTypeLog(EventType eventType, String expectedResult) {
        EventTypeLogSupplier supplier = new EventTypeLogSupplier(eventType);
        assertEquals(expectedResult, supplier.get());
    }
}
