package io.github.nyszyedel.securityinspector;

import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletMapping;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.MappingMatch;

/**
 * Creates a minimal {@link HttpServletRequest} that carries only what request matchers need:
 * method, path, attributes, the servlet context and a default servlet mapping. Every other method returns its
 * type's default value.
 */
final class SimulatedRequest {

	private static final HttpServletMapping DEFAULT_SERVLET_MAPPING = new HttpServletMapping() {

		@Override
		public String getMatchValue() {
			return "";
		}

		@Override
		public String getPattern() {
			return "/";
		}

		@Override
		public String getServletName() {
			return "dispatcherServlet";
		}

		@Override
		public MappingMatch getMappingMatch() {
			return MappingMatch.DEFAULT;
		}

	};

	private SimulatedRequest() {
	}

	static HttpServletRequest create(String method, String path, ServletContext servletContext) {
		return create(method, path, Map.of(), servletContext);
	}

	static HttpServletRequest create(String method, String path, Map<String, String> headers,
			ServletContext servletContext) {
		return create(DispatcherType.REQUEST, method, path, headers, servletContext);
	}

	static HttpServletRequest createError(String path, ServletContext servletContext) {
		return create(DispatcherType.ERROR, "GET", path, Map.of(), servletContext);
	}

	private static HttpServletRequest create(DispatcherType dispatcherType, String method, String path,
			Map<String, String> headers, ServletContext servletContext) {
		Map<String, String> headerValues = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
		headerValues.putAll(headers);
		Map<String, Object> attributes = new HashMap<>();
		return (HttpServletRequest) Proxy.newProxyInstance(SimulatedRequest.class.getClassLoader(),
				new Class<?>[] { HttpServletRequest.class }, (proxy, invoked, args) -> switch (invoked.getName()) {
					case "getMethod" -> method;
					case "getRequestURI", "getServletPath" -> path;
					case "getRequestURL" -> new StringBuffer("http://localhost").append(path);
					case "getContextPath" -> "";
					case "getScheme" -> "http";
					case "getServerName" -> "localhost";
					case "getServerPort" -> 80;
					case "getDispatcherType" -> dispatcherType;
					case "getHttpServletMapping" -> DEFAULT_SERVLET_MAPPING;
					case "getServletContext" -> servletContext;
					case "getAttribute" -> attributes.get((String) args[0]);
					case "setAttribute" -> attributes.put((String) args[0], args[1]);
					case "removeAttribute" -> attributes.remove((String) args[0]);
					case "getHeader" -> headerValues.get((String) args[0]);
					case "getHeaders" -> headerValues.containsKey((String) args[0])
							? Collections.enumeration(List.of(headerValues.get((String) args[0])))
							: Collections.emptyEnumeration();
					case "getHeaderNames" -> Collections.enumeration(headerValues.keySet());
					case "getAttributeNames", "getParameterNames" -> Collections.emptyEnumeration();
					case "getParameterMap" -> Map.of();
					case "toString" -> method + " " + path;
					case "hashCode" -> System.identityHashCode(proxy);
					case "equals" -> proxy == args[0];
					default -> defaultValue(invoked.getReturnType());
				});
	}

	private static Object defaultValue(Class<?> type) {
		if (type == boolean.class) {
			return false;
		}
		if (type == int.class) {
			return 0;
		}
		if (type == long.class) {
			return 0L;
		}
		return null;
	}

}
