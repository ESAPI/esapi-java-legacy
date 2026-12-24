package org.owasp.esapi.codecs;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

public class PercentCodecTest {
    @Test
    public void testPercentDecode(){
        Codec codec = new PercentCodec();

        String expected = " ";
        assertEquals(expected, codec.decode("%20"));
    }
}
