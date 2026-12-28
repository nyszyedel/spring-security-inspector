package io.github.nyszyedel.securityinspector;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * An Actuator endpoint that hands out secrets or changes the application, and that anonymous users can call.
 *
 * @param endpoint method and path pattern, for example {@code GET /actuator/heapdump}
 * @param risk what a stranger can do with it
 */
public record OpenActuatorEndpoint(String endpoint, String risk) {

	/** Operations with a path variable append its name, for example {@code loggers-name}. */
	private static final Pattern ID = Pattern.compile("Actuator web endpoint '([^'-]+).*'");

	private static final Map<String, String> RISKS = Map.ofEntries(
			Map.entry("GET heapdump", "hands out the memory with passwords, tokens and user data"),
			Map.entry("GET env", "shows the configuration"),
			Map.entry("GET configprops", "shows the configuration"),
			Map.entry("GET logfile", "shows the log"),
			Map.entry("GET httpexchanges", "shows the requests of other users"),
			Map.entry("GET auditevents", "shows the names of users who log in"),
			Map.entry("GET sessions", "shows the sessions of users"),
			Map.entry("DELETE sessions", "logs users out"),
			Map.entry("POST env", "changes the configuration"),
			Map.entry("POST loggers", "changes the log levels"),
			Map.entry("POST shutdown", "stops the application"),
			Map.entry("POST restart", "restarts the application"),
			Map.entry("DELETE caches", "clears the caches"));

	static List<OpenActuatorEndpoint> find(SecurityFilterChainInspector inspector) {
		Map<String, OpenActuatorEndpoint> found = new LinkedHashMap<>();
		for (EndpointDescription endpoint : inspector.endpoints()) {
			String operation = operation(endpoint);
			if (endpoint.open() && RISKS.containsKey(operation) && !needsCsrfToken(endpoint, inspector)) {
				found.putIfAbsent(operation, new OpenActuatorEndpoint(endpoint.method() + " " + endpoint.pattern(),
						RISKS.get(operation)));
			}
		}
		return List.copyOf(found.values());
	}

	private static String operation(EndpointDescription endpoint) {
		Matcher id = ID.matcher(endpoint.handler());
		return id.matches() ? endpoint.method() + " " + id.group(1) : "";
	}

	private static boolean needsCsrfToken(EndpointDescription endpoint, SecurityFilterChainInspector inspector) {
		return Boolean.TRUE.equals(
				inspector.simulate(endpoint.method(), Endpoints.samplePath(endpoint.pattern()), List.of())
					.csrfTokenRequired());
	}

	/**
	 * @param endpoints at least one open endpoint
	 * @return a log message that explains the problem and how to fix it
	 */
	public static String message(List<OpenActuatorEndpoint> endpoints) {
		return "Anonymous users can call sensitive Actuator endpoints: " + endpoints.stream()
			.map((endpoint) -> endpoint.endpoint() + " " + endpoint.risk())
			.collect(Collectors.joining(", "))
				+ ". Require a role for EndpointRequest.toAnyEndpoint().excluding(\"health\") before the rule that "
				+ "opens them, or do not expose them.";
	}

}
