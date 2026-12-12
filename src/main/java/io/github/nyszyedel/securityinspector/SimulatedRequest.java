package io.github.nyszyedel.securityinspector;

import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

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
					case "getDispatcherType" -> DispatcherType.REQUEST;
					case "getHttpServletMapping" -> DEFAULT_SERVLET_MAPPING;
					case "getServletContext" -> servletContext;
					case "getAttribute" -> attributes.get((String) args[0]);
					case "setAttribute" -> attributes.put((String) args[0], args[1]);
					case "removeAttribute" -> attributes.remove((String) args[0]);
					case "getAttributeNames", "getHeaderNames", "getParameterNames", "getHeaders" ->
						Collections.emptyEnumeration();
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
