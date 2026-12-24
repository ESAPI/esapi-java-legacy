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

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.owasp.esapi.codecs.Codec;

/**
 * Abstract parameterized test case meant to assist with verifying String api of a Codec implementation.
 * <br/>
 * Sub-classes are expected to provide instances of {@link CodecStringTestTuple} via a static <code>buildTests()</code> method.
 * <br/>
 * For better test naming output specify {@link CodecStringTestTuple#description}.
 */
public abstract class AbstractCodecStringTest {

    protected static class CodecStringTestTuple {
        /** Codec reference to be tested.*/
        public Codec codec;
        /** Set of characters that should be considered 'immune' from decoding processes.*/
        public char[] encodeImmune;
        /** A String representing a contextually encoded String.*/
        public String input;
        /** The decoded representation of the input value.*/
        public String decodedValue;
        /** Optional field to override the toString value of this tuple. */
        public String description;

        /**Default public constructor.*/
        public CodecStringTestTuple() { /* No Op*/ }

        /** {@inheritDoc}*/
        @Override
        public String toString() {
            return description != null ? description : codec.getClass().getSimpleName() + "  " + input;
        }
    }

    /** Checks that when the input is decoded using the specified codec, that the return matches the expected decoded value.*/
    @ParameterizedTest(name = "{0}")
    @MethodSource("buildTests")
    public void testDecode(CodecStringTestTuple tuple) {
        assertEquals(tuple.decodedValue, tuple.codec.decode(tuple.input));
    }

    /** Checks that when the decoded value is encoded (using immunity), that the return matches the provided input.*/
    @ParameterizedTest(name = "{0}")
    @MethodSource("buildTests")
    public void testEncode(CodecStringTestTuple tuple) {
        assertEquals(tuple.input, tuple.codec.encode(tuple.encodeImmune, tuple.decodedValue));
    }

}

