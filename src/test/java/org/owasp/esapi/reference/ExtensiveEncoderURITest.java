package org.owasp.esapi.reference;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.owasp.esapi.ESAPI;
import org.owasp.esapi.Validator;

public class ExtensiveEncoderURITest {
    static List<String> inputs = new ArrayList<>();
    Validator v = ESAPI.validator();

    public static Stream<String> getMyUris() throws Exception {
        URL url = ExtensiveEncoderURITest.class.getResource("/urisForTest.txt");

        try (BufferedReader br = new BufferedReader(new InputStreamReader(url.openStream(), StandardCharsets.UTF_8))) {
            inputs = readAllLines(br);
        }
        return inputs.stream();
    }

    private static List<String> readAllLines(BufferedReader br) throws IOException {
        List<String> lines = new ArrayList<>();
        String line;
        while ((line = br.readLine()) != null) {
            lines.add(line);
        }
        return lines;
    }

    @ParameterizedTest
    @MethodSource("getMyUris")
    public void testUrlsFromFile(String line) {
        String[] values = line.split(",");
        String uri = values[0];
        boolean expected = Boolean.parseBoolean(values[1]);
        assertEquals(expected, v.isValidURI("URL", uri, false));
    }
}
