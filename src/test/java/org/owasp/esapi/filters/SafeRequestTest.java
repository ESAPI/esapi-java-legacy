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
package org.owasp.esapi.filters;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.owasp.esapi.http.MockHttpServletRequest;


/**
 * The Class SafeRequestTest.
 *
 * @author Jeff Williams (jeff.williams@aspectsecurity.com)
 */
public class SafeRequestTest {

    @Test
    public void testGetRequestParameters() {
        System.out.println( "getRequestParameters");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addParameter( "one","1" );
        request.addParameter( "two","2" );
        request.addParameter( "one","3" );
        request.addParameter( "one","4" );
        SecurityWrapperRequest safeRequest = new SecurityWrapperRequest( request );
        String[] params = safeRequest.getParameterValues("one");
        String out = "";
        for (int i = 0; i < params.length; i++ ) out += params[i];
        assertEquals( "134", out );
    }
    @Test
    public void testGetQueryStringNull()
    {
        MockHttpServletRequest req = new MockHttpServletRequest();
        SecurityWrapperRequest wrappedReq;

        req.setQueryString(null);
        wrappedReq = new SecurityWrapperRequest(req);
        assertNull(wrappedReq.getQueryString());
    }

    // Test to ensure null-value contract defined by ServletRequest.getParameterNames(String) is met.
    @Test
    public void testGetParameterValuesReturnsNullWhenParameterDoesNotExistInRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.clearParameters();

        final String paramName = "nonExistentParameter";
        assertNull(request.getParameterValues(paramName));

        SecurityWrapperRequest safeRequest = new SecurityWrapperRequest(request);
        assertNull(safeRequest.getParameterValues(paramName), "Expecting null value to be returned for non-existent parameter.");
    }
    @Test
    public void testGetParameterValuesReturnsCorrectValueWhenParameterExistsInRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.clearParameters();

        final String paramName = "existentParameter";
        final String paramValue = "foobar";
        request.addParameter(paramName, paramValue);
        assertTrue(request.getParameterValues(paramName)[0].equals(paramValue));

        SecurityWrapperRequest safeRequest = new SecurityWrapperRequest(request);
        final String actualParamValue = safeRequest.getParameterValues(paramName)[0];
        assertEquals(paramValue, actualParamValue);
    }
    @Test
    public void testGetParameterValuesReturnsCorrectValuesWhenParameterExistsMultipleTimesInRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.clearParameters();

        final String paramName = "existentParameter";
        final String paramValue_0 = "foobar";
        final String paramValue_1 = "barfoo";
        request.addParameter(paramName, paramValue_0);
        request.addParameter(paramName, paramValue_1);
        assertTrue(request.getParameterValues(paramName)[0].equals(paramValue_0));
        assertTrue(request.getParameterValues(paramName)[1].equals(paramValue_1));

        SecurityWrapperRequest safeRequest = new SecurityWrapperRequest(request);
        final String[] actualParamValues = safeRequest.getParameterValues(paramName);
        assertEquals(paramValue_0, actualParamValues[0]);
        assertEquals(paramValue_1, actualParamValues[1]);
    }
}