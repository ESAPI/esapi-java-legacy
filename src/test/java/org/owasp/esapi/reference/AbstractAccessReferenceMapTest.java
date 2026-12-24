package org.owasp.esapi.reference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import java.lang.reflect.Field;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.mockito.Mockito;


public class AbstractAccessReferenceMapTest {
    @SuppressWarnings("unchecked")
    @Test
    public void testConcurrentAddDirectReference() throws Exception {
        AbstractAccessReferenceMap<Object> map =
                mock(AbstractAccessReferenceMap.class,
                        withSettings()
                                .useConstructor()
                                .defaultAnswer(CALLS_REAL_METHODS));

        Object indirectObj = new Object();
        when(map.getUniqueReference()).thenReturn(indirectObj);

        Map<?, ?> itod = getItod(map);
        Object toAdd = new Object();

        ExecutorService executor =
                Executors.newFixedThreadPool(2);

        CountDownLatch locked = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);

        Future<?> first = executor.submit(() -> {
            synchronized (itod) {
                locked.countDown();
                try {
                    release.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new RuntimeException(e);
                }
            }
            map.addDirectReference(toAdd);
        });

        locked.await(5, TimeUnit.SECONDS);

        Future<?> second = executor.submit(
                () -> map.addDirectReference(toAdd));

        release.countDown();

        first.get(5, TimeUnit.SECONDS);
        second.get(5, TimeUnit.SECONDS);
        executor.shutdown();

        verify(map, times(1)).getUniqueReference();
    }
    
    private static Map<?, ?> getItod(
            AbstractAccessReferenceMap<?> map) throws Exception {
        Field field =
                AbstractAccessReferenceMap.class.getDeclaredField("itod");
        field.setAccessible(true);
        return (Map<?, ?>) field.get(map);
    }

    @SuppressWarnings("unchecked")
    @Test
    public void verifyNoDuplicateKeysOnUpdateReplace() {
        @SuppressWarnings("unchecked")
        final AbstractAccessReferenceMap<Object> map = Mockito.mock(AbstractAccessReferenceMap.class, Mockito.withSettings().useConstructor()
                .defaultAnswer(Mockito.CALLS_REAL_METHODS)
                );
        Object indirectObj1 = new Object();
        Object indirectObj2 = new Object();
        Mockito.when(map.getUniqueReference()).thenReturn(indirectObj1);

        Object direct1 = new Object();
        Object direct2 = new Object();

        map.addDirectReference(direct1);

        Mockito.reset(map);

        Set<Object> newDirectElements = new HashSet<>();
        newDirectElements.add(direct2);
        newDirectElements.add(direct1);

        Mockito.when(map.getUniqueReference()).thenReturn(indirectObj1).thenReturn(indirectObj2);

        map.update(newDirectElements);

        //Needs to be called 2 times to get past the first duplicate key. This verifies that we're inserting unique pairs.
        Mockito.verify(map, Mockito.times(2)).getUniqueReference();

        assertEquals(indirectObj1, map.getIndirectReference(direct1));
        assertEquals(indirectObj2, map.getIndirectReference(direct2));
    }
}
