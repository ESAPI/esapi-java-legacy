/**
 * OWASP Enterprise Security API (ESAPI)
 *
 * This file is part of the Open Web Application Security Project (OWASP)
 * Enterprise Security API (ESAPI) project. For details, please see
 *  <a href="http://www.owasp.org/index.php/ESAPI">http://www.owasp.org/index.php/ESAPI</a>.
 *
 * Copyright (c) 2008-2018 - The OWASP Foundation
 *
 * The ESAPI is published by OWASP under the BSD license. You should read and accept the
 * LICENSE before you use, modify, and/or redistribute this software.
 *
 */

package org.owasp.esapi.codecs.percent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.owasp.esapi.codecs.percent.PercentCodecStringTest.PERCENT_CODEC_IMMUNE;

import java.util.ArrayList;
import java.util.Collection;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.owasp.esapi.codecs.PercentCodec;
import org.owasp.esapi.codecs.PushbackString;
import org.owasp.esapi.codecs.abstraction.AbstractCodecCharacterTest;

/**
 *  Codec validation focused on the PercentCodec Character-based api.
 *
 */
public class PercentCodecCharacterTest extends AbstractCodecCharacterTest {

    public static Stream<CodecCharacterTestTuple> buildTests() {
        Collection<CodecCharacterTestTuple> tuples = new ArrayList<>();

        tuples.add(newTuple("%3C", Character.valueOf('<')));

        tuples.add(newTuple("%00", Character.MIN_VALUE));
        tuples.add(newTuple("%3D", '='));
        tuples.add(newTuple("%26", '&'));

        for (char c : PERCENT_CODEC_IMMUNE) {
            tuples.add(newTuple(Character.toString(c), c));
        }

        return tuples.stream();
    }

    private static CodecCharacterTestTuple newTuple(String encodedInput, Character decoded) {
        CodecCharacterTestTuple tuple = new CodecCharacterTestTuple();
        tuple.codec = new PercentCodec();
        tuple.encodeImmune = PERCENT_CODEC_IMMUNE;
        tuple.decodedValue = decoded;
        tuple.input = encodedInput;

        return tuple;
    }

    @Override
    @ParameterizedTest(name = "{0}")
    @MethodSource("buildTests")
    public void testDecodePushbackSequence(CodecCharacterTestTuple tuple) {
        // check duplicated from PushbackSequence handling in PercentCodec.
        boolean inputIsEncoded = tuple.input.startsWith("%");

        if (inputIsEncoded) {
            assertInputIsDecodedToValue(tuple);
        } else {
            assertInputIsDecodedToNull(tuple);
        }
    }

    /**
     * tests that when Input is decoded through a PushbackString that the decodedValue reference is returned and that
     * the PushbackString index has incremented.
     */
    @SuppressWarnings("unchecked")
    private void assertInputIsDecodedToValue(CodecCharacterTestTuple tuple) {
        PushbackString pbs = new PushbackString(tuple.input);
        int startIndex = pbs.index();
        assertEquals(tuple.decodedValue, tuple.codec.decodeCharacter(pbs));
        assertTrue(startIndex < pbs.index());
    }

    /**
     * tests that when Input is decoded through a PushbackString that null is returned and that the PushbackString index
     * remains unchanged.
     */
    @SuppressWarnings("unchecked")
    private void assertInputIsDecodedToNull(CodecCharacterTestTuple tuple) {
        PushbackString pbs = new PushbackString(tuple.input);
        int startIndex = pbs.index();
        assertEquals(null, tuple.codec.decodeCharacter(pbs));
        assertEquals(startIndex, pbs.index());
    }

}
