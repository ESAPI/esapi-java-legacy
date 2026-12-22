package org.owasp.esapi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;

import org.junit.jupiter.api.Test;

public class StringUtilitiesTest {

  
    /** Test the getLevenshteinDistance() method. */
    @Test
    public void testGetLevenshteinDistance() {
        String src    = "GUMBO";
        String target = "GAMBOL";
        assertTrue( 2 == StringUtilities.getLevenshteinDistance(src, target) );
        assertTrue( 2 == StringUtilities.getLevenshteinDistance(target, src) );
        assertTrue( 0 == StringUtilities.getLevenshteinDistance(src, src) );
        assertTrue( 5 == StringUtilities.getLevenshteinDistance(src, "") );
        assertTrue( 6 == StringUtilities.getLevenshteinDistance("", target) );

        try {
            @SuppressWarnings("unused")
            int ldist = StringUtilities.getLevenshteinDistance(null, "abc");
        } catch ( IllegalArgumentException ex ) {
            assertTrue( ex.getClass().getName().equals( IllegalArgumentException.class.getName() ));
        }

        try {
            @SuppressWarnings("unused")
            int ldist = StringUtilities.getLevenshteinDistance("abc", null);
        } catch ( IllegalArgumentException ex ) {
            assertTrue( ex.getClass().getName().equals( IllegalArgumentException.class.getName() ));
        }
    }

    /** Test the union() method. */
    @Test
    public void testUnion() {
        char[] a1 = { 'a', 'b', 'c' };
        char[] a2 = { 'c', 'd', 'e' };
        char[] union = StringUtilities.union(a1, a2);
        assertTrue( Arrays.equals( union, new char[] {'a','b','c','d','e' } ) );
    }

    /** Test the contains() method. */
    public void contains() {
        StringBuilder sb = new StringBuilder( "abc" );
        assertTrue( StringUtilities.contains(sb, 'b') );
        assertFalse( StringUtilities.contains(sb, 'x') );
    }

    /** Test the notNullOrEmpty() method. */
    @Test
    public void testNotNullOrEmpty() {
        String str = "A string";
        assertTrue( StringUtilities.notNullOrEmpty(str, false) );
        assertTrue( StringUtilities.notNullOrEmpty(str, true) );
        str = "   A  string  ";
           assertTrue( StringUtilities.notNullOrEmpty(str, false) );
        assertTrue( StringUtilities.notNullOrEmpty(str, true) );
        str = "   ";
           assertTrue( StringUtilities.notNullOrEmpty(str, false) );
        assertFalse( StringUtilities.notNullOrEmpty(str, true) );
        str = "";
           assertFalse( StringUtilities.notNullOrEmpty(str, false) );
        assertFalse( StringUtilities.notNullOrEmpty(str, true) );
        str = null;
           assertFalse( StringUtilities.notNullOrEmpty(str, false) );
        assertFalse( StringUtilities.notNullOrEmpty(str, true) );
    }

    @Test
    public void testReplaceNull() {
        assertEquals( "TEST", StringUtilities.replaceNull( "TEST", "ABCD" ) );
        assertEquals( "REPLACED", StringUtilities.replaceNull( "NULL", "REPLACED" ) );
        assertEquals( "Replaced", StringUtilities.replaceNull( null, "Replaced" ) );
        assertEquals( "Replaced", StringUtilities.replaceNull( "         ", "Replaced" ) );
        assertEquals( "   Test   ", StringUtilities.replaceNull( "   Test   ", "Replaced" ) );
        assertEquals( "Replaced", StringUtilities.replaceNull( "     NULL ", "Replaced" ) );
    }

    @Test
    public void testStripControls() {
        // valid characters are preserved
        assertEquals( "\u0021abc\u007e", StringUtilities.stripControls( "\u0021abc\u007e" ) );
        // control characters become spaces
        assertEquals( " a b c ", StringUtilities.stripControls( "\u0000a\u0020b\u007fc\uffff" ) );
        // blank strings are preserved
        assertEquals( "", StringUtilities.stripControls( "" ) );
        assertEquals( "     ", StringUtilities.stripControls( "     " ) );
        assertEquals( null, StringUtilities.stripControls( null ) );
    }

    @Test
    public void testIsEmpty() {
        assertTrue(StringUtilities.isEmpty(null));
        assertTrue(StringUtilities.isEmpty(""));
        assertFalse(StringUtilities.isEmpty(" "));
        assertFalse(StringUtilities.isEmpty("foo"));
    }
}
