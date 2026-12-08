package org.cysecurity.cspf.jvl.controller;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;
import javax.servlet.http.HttpServletRequest;
import junit.framework.TestCase;

/**
 * Verifies that PaymentServices.lookupCard binds cardId as a parameter
 * instead of concatenating it into the SQL text.
 */
public class PaymentServicesTest extends TestCase {

    private final List<String> preparedSql = new ArrayList<String>();
    private final List<Object[]> boundParams = new ArrayList<Object[]>();
    private boolean plainStatementCreated;

    private HttpServletRequest requestWith(final String cardId) {
        return (HttpServletRequest) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[] { HttpServletRequest.class },
                new InvocationHandler() {
                    public Object invoke(Object proxy, Method m, Object[] args) {
                        if ("getParameter".equals(m.getName()) && "cardId".equals(args[0])) {
                            return cardId;
                        }
                        return null;
                    }
                });
    }

    private PaymentServices serviceWithFakeDb() {
        return new PaymentServices() {
            public Connection getDatabaseConnection() {
                return (Connection) Proxy.newProxyInstance(
                        getClass().getClassLoader(),
                        new Class[] { Connection.class },
                        new InvocationHandler() {
                            public Object invoke(Object proxy, Method m, Object[] args) {
                                if ("prepareStatement".equals(m.getName())) {
                                    preparedSql.add((String) args[0]);
                                    return fakePreparedStatement();
                                }
                                if ("createStatement".equals(m.getName())) {
                                    plainStatementCreated = true;
                                }
                                throw new UnsupportedOperationException(m.getName());
                            }
                        });
            }
        };
    }

    private PreparedStatement fakePreparedStatement() {
        return (PreparedStatement) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[] { PreparedStatement.class },
                new InvocationHandler() {
                    public Object invoke(Object proxy, Method m, Object[] args) {
                        if ("setString".equals(m.getName())) {
                            boundParams.add(args);
                            return null;
                        }
                        if ("executeQuery".equals(m.getName())) {
                            return emptyResultSet();
                        }
                        throw new UnsupportedOperationException(m.getName());
                    }
                });
    }

    private ResultSet emptyResultSet() {
        return (ResultSet) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[] { ResultSet.class },
                new InvocationHandler() {
                    public Object invoke(Object proxy, Method m, Object[] args) {
                        if ("next".equals(m.getName())) {
                            return Boolean.FALSE;
                        }
                        throw new UnsupportedOperationException(m.getName());
                    }
                });
    }

    public void testCardIdIsBoundAsParameter() throws Exception {
        String result = serviceWithFakeDb().lookupCard(requestWith("42"));

        assertNull(result);
        assertEquals(1, preparedSql.size());
        assertTrue(preparedSql.get(0).contains("id = ?"));
        assertEquals(1, boundParams.size());
        assertEquals(Integer.valueOf(1), boundParams.get(0)[0]);
        assertEquals("42", boundParams.get(0)[1]);
        assertFalse(plainStatementCreated);
    }

    public void testInjectionPayloadNeverReachesSqlText() throws Exception {
        String payload = "' OR '1'='1' --";

        serviceWithFakeDb().lookupCard(requestWith(payload));

        assertEquals(1, preparedSql.size());
        assertFalse(preparedSql.get(0).contains(payload));
        assertFalse(preparedSql.get(0).contains("OR '1'='1'"));
        assertEquals(payload, boundParams.get(0)[1]);
        assertFalse(plainStatementCreated);
    }
}
