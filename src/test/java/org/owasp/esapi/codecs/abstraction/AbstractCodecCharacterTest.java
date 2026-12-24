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

package org.owasp.esapi.codecs.abstraction;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Arrays;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.owasp.esapi.codecs.Codec;
import org.owasp.esapi.codecs.PushbackString;

/**
 * Abstract parameterized test case meant to assist with verifying Character api of a Codec implementation.
 * <br/>
 * Sub-classes are expected to provide instances of {@link CodecCharacterTestTuple} via a static <code>buildTests()</code> method.
 * <br/>
 * For better test naming output specify {@link CodecCharacterTestTuple#description}.
 */
public abstract class AbstractCodecCharacterTest {

    /** Test Data Tuple.*/
    protected static class CodecCharacterTestTuple {
        /** Codec reference to be tested.*/
        public Codec codec;
        /** Set of characters that should be considered 'immune' from decoding processes.*/
        public char[] encodeImmune;
        /** A String representing a single encoded character.*/
        public String input;
        /** The single character that input represents.*/
        public Character decodedValue;
        /** Optional field to override the toString value of this tuple. */
        public String description;

        /**Default public constructor.*/
        public CodecCharacterTestTuple() { /* No Op*/ }
        /** {@inheritDoc}*/
        @Override
        public String toString() {
            return description != null ? description : codec.getClass().getSimpleName() + "  " + input;
        }
    }

    /** Checks that the input value matches the result of the codec encoding the decoded value.  */
    @ParameterizedTest(name = "{0}")
    @MethodSource("buildTests")
    public void testEncodeCharacter(CodecCharacterTestTuple tuple) {
        assertEquals(tuple.input, tuple.codec.encodeCharacter(tuple.encodeImmune, tuple.decodedValue));
    }

    /** Checks encoding the character as a String.
     * <br/>
     * If the decoded value is in the immunity list, the the decoded value should be returned from the encode call.
     * Otherwise, input is expected as the return.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("buildTests")
    public void testEncode(CodecCharacterTestTuple tuple) {
        String expected = Arrays.asList(tuple.encodeImmune).contains(tuple.decodedValue) ? tuple.decodedValue.toString() : tuple.input;
        assertEquals(expected, tuple.codec.encode(tuple.encodeImmune, tuple.decodedValue.toString()));
    }

    /**  Checks that decoding the input value yields the decodedValue.*/
    @ParameterizedTest(name = "{0}")
    @MethodSource("buildTests")
    public void testDecode(CodecCharacterTestTuple tuple) {
        assertEquals(tuple.decodedValue.toString(), tuple.codec.decode(tuple.input));
    }

    /** Checks that the encoded input String is correctly decoded to the single decodedValue character reference.*/
    @ParameterizedTest(name = "{0}")
    @MethodSource("buildTests")
    public void testDecodePushbackSequence(CodecCharacterTestTuple tuple) {
        assertEquals(tuple.decodedValue, tuple.codec.decodeCharacter(new PushbackString(tuple.input)));
    }

}
