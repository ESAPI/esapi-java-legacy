package org.owasp.esapi.logging.appender;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.owasp.esapi.Logger;

public class EventTypeLogSupplierIgnoreEventTypeTest {

    public static Stream<Arguments> assembleTests() {
        return Stream.of(
                Arguments.of(Logger.EVENT_FAILURE, ""),
                Arguments.of(Logger.EVENT_SUCCESS, ""),
                Arguments.of(Logger.EVENT_UNSPECIFIED, ""),
                Arguments.of(Logger.SECURITY_AUDIT, ""),
                Arguments.of(Logger.SECURITY_FAILURE, ""),
                Arguments.of(Logger.SECURITY_SUCCESS, ""),
                Arguments.of(null, "")
        );
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @MethodSource("assembleTests")
    public void testEventTypeLogIgnoreEventType(Logger.EventType eventType, String expectedResult) {
        EventTypeLogSupplier supplier = new EventTypeLogSupplier(eventType);
        supplier.setLogEventType(false);
        assertEquals(expectedResult, supplier.get());
    }
}
