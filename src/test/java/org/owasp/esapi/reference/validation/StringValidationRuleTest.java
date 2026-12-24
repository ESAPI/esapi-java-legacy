package org.owasp.esapi.reference.validation;



import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.owasp.esapi.Encoder;
import org.owasp.esapi.ValidationErrorList;
import org.owasp.esapi.errors.ValidationException;

public class StringValidationRuleTest {
    @Test
    public void testWhitelistPattern() throws ValidationException {

        StringValidationRule validationRule = new StringValidationRule("Alphabetic");

        assertEquals("Magnum44", validationRule.getValid("", "Magnum44"));
        validationRule.addWhitelistPattern("^[a-zA-Z]*");
        try {
            validationRule.getValid("", "Magnum44");
            fail("Expected Exception not thrown");
        }
        catch (ValidationException ve) {
            assertNotNull(ve.getMessage());
        }
        assertEquals("MagnumPI", validationRule.getValid("", "MagnumPI"));

    }
    @Test
    public void testWhitelistPattern_Invalid() throws ValidationException {

        StringValidationRule validationRule = new StringValidationRule("");

        //null white list patterns throw IllegalArgumentException
        try {
            String pattern = null;
            validationRule.addWhitelistPattern(pattern);
            fail("Expected Exception not thrown");
        }
        catch (IllegalArgumentException ie) {
            assertNotNull(ie.getMessage());
        }

        try {
            java.util.regex.Pattern pattern = null;
            validationRule.addWhitelistPattern(pattern);
            fail("Expected Exception not thrown");
        }
        catch (IllegalArgumentException ie) {
            assertNotNull(ie.getMessage());
        }

        //invalid white list patterns throw PatternSyntaxException
        try {
            String pattern = "_][0}[";
            validationRule.addWhitelistPattern(pattern);
            fail("Expected Exception not thrown");
        }
        catch (IllegalArgumentException ie) {
            assertNotNull(ie.getMessage());
        }
    }
    @Test
    public void testWhitelist() {
        StringValidationRule validationRule = new StringValidationRule("");

        char[] whitelistArray = new char[] {'a', 'b', 'c'};
        assertEquals("abc", validationRule.whitelist("12345abcdef", whitelistArray));
    }
    @Test
    public void testBlacklistPattern() throws ValidationException {

        StringValidationRule validationRule = new StringValidationRule("NoAngleBrackets");

        assertEquals("beg <script> end", validationRule.getValid("", "beg <script> end"));
        validationRule.addBlacklistPattern("^.*(<|>).*");
        try {
            validationRule.getValid("", "beg <script> end");
            fail("Expected Exception not thrown");
        }
        catch (ValidationException ve) {
            assertNotNull(ve.getMessage());
        }
        assertEquals("beg script end", validationRule.getValid("", "beg script end"));
    }
    @Test
    public void testBlacklistPattern_Invalid() throws ValidationException {

        StringValidationRule validationRule = new StringValidationRule("");

        //null black list patterns throw IllegalArgumentException
        try {
            String pattern = null;
            validationRule.addBlacklistPattern(pattern);
            fail("Expected Exception not thrown");
        }
        catch (IllegalArgumentException ie) {
            assertNotNull(ie.getMessage());
        }

        try {
            java.util.regex.Pattern pattern = null;
            validationRule.addBlacklistPattern(pattern);
            fail("Expected Exception not thrown");
        }
        catch (IllegalArgumentException ie) {
            assertNotNull(ie.getMessage());
        }

        //invalid black list patterns throw PatternSyntaxException
        try {
            String pattern = "_][0}[";
            validationRule.addBlacklistPattern(pattern);
            fail("Expected Exception not thrown");
        }
        catch (IllegalArgumentException ie) {
            assertNotNull(ie.getMessage());
        }
    }
    @Test
    public void testCheckLengths() throws ValidationException {

        StringValidationRule validationRule = new StringValidationRule("Max12_Min2");
        validationRule.setMinimumLength(2);
        validationRule.setMaximumLength(12);

        assertTrue(validationRule.isValid("", "12"));
        assertTrue(validationRule.isValid("", "123456"));
        assertTrue(validationRule.isValid("", "ABCDEFGHIJKL"));

        assertFalse(validationRule.isValid("", "1"));
        assertFalse(validationRule.isValid("", "ABCDEFGHIJKLM"));

        ValidationErrorList errorList = new ValidationErrorList();
        assertEquals("1234567890", validationRule.getValid("", "1234567890", errorList));
        assertEquals(0, errorList.size());
        assertEquals(null, validationRule.getValid("", "123456789012345", errorList));
        assertEquals(1, errorList.size());
    }
    @Test
    public void testAllowNull() throws ValidationException {

        StringValidationRule validationRule = new StringValidationRule("");

        assertFalse(validationRule.isAllowNull());
        assertFalse(validationRule.isValid("", null));

        validationRule.setAllowNull(true);
        assertTrue(validationRule.isAllowNull());
        assertTrue(validationRule.isValid("", null));
    }
    @Test
    public void testSetCanonicalize() throws ValidationException {
        String context = "test-scope";
        String inputString = "SomeInputValue";
        String encoderReturn = "MockReturnValue";
        Encoder mockEncoder = Mockito.mock(Encoder.class);
        Mockito.when(mockEncoder.canonicalize(inputString)).thenReturn(encoderReturn);
        StringValidationRule testRule = new StringValidationRule(context, mockEncoder);
        String valid = testRule.getValid(context, inputString);
        assertEquals(encoderReturn, valid);
        Mockito.verify(mockEncoder, Mockito.times(1)).canonicalize(inputString);
        Mockito.reset(mockEncoder);

        testRule.setCanonicalize(false);
        valid = testRule.getValid(context, inputString);
        assertEquals(inputString, valid);
        Mockito.verify(mockEncoder, Mockito.times(0)).canonicalize(inputString);
    }

}
