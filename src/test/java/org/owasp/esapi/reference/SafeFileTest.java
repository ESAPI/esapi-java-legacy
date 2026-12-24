/**
 * OWASP Enterprise Security API (ESAPI)
 *
 * This file is part of the Open Web Application Security Project (OWASP)
 * Enterprise Security API (ESAPI) project. For details, please see
 * <a href="http://www.owasp.org/index.php/ESAPI">http://www.owasp.org/index.php/ESAPI</a>.
 *
 * Copyright (c) 2007 - The OWASP Foundation
 *
 * The ESAPI is published by OWASP under the BSD license. You should read and accept the
 * LICENSE before you use, modify, and/or redistribute this software.
 *
 * @author Jeff Williams <a href="http://www.aspectsecurity.com">Aspect Security</a>
 * @created 2007
 */
package org.owasp.esapi.reference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.File;
import java.util.Iterator;
import java.util.Set;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.esapi.SafeFile;
import org.owasp.esapi.errors.ValidationException;
import org.owasp.esapi.util.CollectionsUtil;
import org.owasp.esapi.util.FileTestUtils;

/**
 * @author Jeff Williams (jeff.williams@aspectsecurity.com)
 */
public class SafeFileTest
{
    private static final Class CLASS = SafeFileTest.class;
    private static final String CLASS_NAME = CLASS.getName();
    /** Name of the file in the temporary directory */
    private static final String TEST_FILE_NAME = "test.file";
    private static final Set GOOD_FILE_CHARS = CollectionsUtil.strToUnmodifiableSet("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" /* + "." */);
    private static final Set BAD_FILE_CHARS = CollectionsUtil.strToUnmodifiableSet("\u0000" + /*(File.separatorChar == '/' ? '\\' : '/') +*/ "*|<>?:" /*+ "~!@#$%^&(){}[],`;"*/);

    private File testDir = null;
    private File testFile = null;

    String pathWithNullByte = "/temp/file.txt" + (char)0;

    /**
     * {@inheritDoc}
     */
    @BeforeEach
    public void setUp() throws Exception
    {
        // create a file to test with
        testDir = FileTestUtils.createTmpDirectory(CLASS_NAME).getCanonicalFile();
        testFile = new File(testDir, TEST_FILE_NAME);
        testFile.createNewFile();
        testFile = testFile.getCanonicalFile();
    }

    /**
     * {@inheritDoc}
     */
    @AfterEach
    public void tearDown() throws Exception
    {
        FileTestUtils.deleteRecursively(testDir);
    }
    @Test
    public void testEscapeCharactersInFilename() {
        System.out.println("testEscapeCharactersInFilenameInjection");
        File tf = testFile;
        if ( tf.exists() ) {
            System.out.println( "File is there: " + tf );
        }

        try {
            File sf = new SafeFile(testDir, "test^.file" );
        } catch (ValidationException e) {
            assertEquals("Invalid directory", e.getMessage());
        }

    }
    @Test
    public void testEscapeCharacterInDirectoryInjection() {
        System.out.println("testEscapeCharacterInDirectoryInjection");
        try {
            File sf = new SafeFile(testDir, "test\\^.^.\\file");
        } catch (ValidationException e) {
            assertEquals("Invalid directory", e.getMessage());
        }
    }
    @Test
    public void testJavaFileInjectionGood() throws ValidationException
    {
        for(Iterator i=GOOD_FILE_CHARS.iterator();i.hasNext();)
        {
            String ch = i.next().toString();    // avoids generic issues in 1.4&1.5
            File sf = new SafeFile(testDir, TEST_FILE_NAME + ch);
            assertFalse(sf.exists(), "File \"" + TEST_FILE_NAME + ch + "\" should not exist ((int)ch=" + (int)ch.charAt(0) + ").");
            sf = new SafeFile(testDir, TEST_FILE_NAME + ch + "test");
            assertFalse(sf.exists(), "File \"" + TEST_FILE_NAME + ch + "\" should not exist ((int)ch=" + (int)ch.charAt(0) + ").");
        }
    }
    @Test
    public void testJavaFileInjectionBad()
    {
        for(Iterator i=BAD_FILE_CHARS.iterator();i.hasNext();)
        {
            String ch = i.next().toString();    // avoids generic issues in 1.4&1.5
            try
            {
                File sf = new SafeFile(testDir, TEST_FILE_NAME + ch);
                fail("Able to create SafeFile \"" + TEST_FILE_NAME + ch + "\" ((int)ch=" + (int)ch.charAt(0) + ").");
            }
            catch(ValidationException expected)
            {
            }
            try
            {
                File sf = new SafeFile(testDir, TEST_FILE_NAME + ch  + "test");
                fail("Able to create SafeFile \"" + TEST_FILE_NAME + ch + "\" ((int)ch=" + (int)ch.charAt(0) + ").");
            }
            catch(ValidationException expected)
            {
            }
        }
    }
    @Test
    public void testMultipleJavaFileInjectionGood() throws ValidationException
    {
        for(Iterator i=GOOD_FILE_CHARS.iterator();i.hasNext();)
        {
            String ch = i.next().toString();    // avoids generic issues in 1.4&1.5
            ch = ch + ch + ch;
            File sf = new SafeFile(testDir, TEST_FILE_NAME + ch);
            assertFalse(sf.exists(), "File \"" + TEST_FILE_NAME + ch + "\" should not exist ((int)ch=" + (int)ch.charAt(0) + ").");
            sf = new SafeFile(testDir, TEST_FILE_NAME + ch + "test");
            assertFalse(sf.exists(), "File \"" + TEST_FILE_NAME + ch + "\" should not exist ((int)ch=" + (int)ch.charAt(0) + ").");
        }
    }
    @Test
    public void testMultipleJavaFileInjectionBad()
    {
        for(Iterator i=BAD_FILE_CHARS.iterator();i.hasNext();)
        {
            String ch = i.next().toString();    // avoids generic issues in 1.4&1.5
            ch = ch + ch + ch;
            try
            {
                File sf = new SafeFile(testDir, TEST_FILE_NAME + ch);
                fail("Able to create SafeFile \"" + TEST_FILE_NAME + ch + "\" ((int)ch=" + (int)ch.charAt(0) + ").");
            }
            catch(ValidationException expected)
            {
            }
            try
            {
                File sf = new SafeFile(testDir, TEST_FILE_NAME + ch  + "test");
                fail("Able to create SafeFile \"" + TEST_FILE_NAME + ch + "\" ((int)ch=" + (int)ch.charAt(0) + ").");
            }
            catch(ValidationException expected)
            {
            }
        }
    }
    @Test
    public void testAlternateDataStream() {
        try
        {
            File sf = new SafeFile(testDir, TEST_FILE_NAME + ":secret.txt");
            fail("Able to construct SafeFile for alternate data stream: " + sf.getPath());
        }
        catch(ValidationException expected)
        {
        }
    }

    static public String toHex(final byte b) {
        final char hexDigit[] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
        final char[] array = { hexDigit[(b >> 4) & 0x0f], hexDigit[b & 0x0f] };
        return new String(array);
    }
    @Test
    public void testCreatePath() throws Exception
    {
        SafeFile sf = new SafeFile(testFile.getPath());
        assertTrue(sf.exists());
    }
    @Test
    public void testCreateParentPathName() throws Exception
    {
        SafeFile sf = new SafeFile(testDir, testFile.getName());
        assertTrue(sf.exists());
    }
    @Test
    public void testCreateParentFileName() throws Exception
    {
        SafeFile sf = new SafeFile(testFile.getParentFile(), testFile.getName());
        assertTrue(sf.exists());
    }
    @Test
    public void testCreateURI() throws Exception
    {
        SafeFile sf = new SafeFile(testFile.toURI());
        assertTrue(sf.exists());
    }
    @Test
    public void testCreateFileNamePercentNull()
    {
        try
        {
            SafeFile sf = new SafeFile(testDir + File.separator + "file%00.txt");
            fail("no exception thrown for file name with percent encoded null");
        }
        catch(ValidationException expected)
        {
        }
    }
    @Test
    public void testCreateFileNameQuestion()
    {
        try
        {
            SafeFile sf = new SafeFile(testFile.getParent() + File.separator + "file?.txt");
            fail("no exception thrown for file name with question mark in it");
        }
        catch(ValidationException e)
        {
            // expected
        }
    }
    @Test
    public void testCreateFileNameNull()
    {
        try
        {
            SafeFile sf = new SafeFile(testFile.getParent() + File.separator + "file" + ((char)0) + ".txt");
            fail("no exception thrown for file name with null in it");
        }
        catch(ValidationException e)
        {
            // expected
        }
    }
    @Test
    public void testCreateFileHighByte()
    {
        try
        {
            SafeFile sf = new SafeFile(testFile.getParent() + File.separator + "file" + ((char)160) + ".txt");
            fail("no exception thrown for file name with high byte in it");
        }
        catch(ValidationException e)
        {
            // expected
        }
    }
    @Test
    public void testCreateParentPercentNull()
    {
        try
        {
            SafeFile sf = new SafeFile(testFile.getParent() + File.separator + "file%00.txt");
            fail("no exception thrown for file name with percent encoded null");
        }
        catch(ValidationException e)
        {
            // expected
        }
    }

    @Test
    public final void testSafeFileShouldAcceptEmptyPath() throws ValidationException
    {
        String filename = "hello.txt";
        //API dictates that NPE should be thrown.
        try{
            SafeFile file = new SafeFile(filename);
        }catch(NullPointerException npe){
            assertNotNull(npe);
        }


    }
}