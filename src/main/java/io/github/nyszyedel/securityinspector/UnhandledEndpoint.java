package io.github.nyszyedel.securityinspector;

import java.util.List;
import java.util.stream.Collectors;

/**
 * An endpoint that no filter chain handles, so Spring Security does nothing for its requests.
 *
 * @param endpoint method and path pattern, for example {@code GET /reports/{id}}
 * @param handler controller method or Actuator endpoint that handles the request
 */
public record UnhandledEndpoint(String endpoint, String handler) {

	private static final int EXAMPLES = 5;

	static List<UnhandledEndpoint> find(SecurityFilterChainInspector inspector) {
		return inspector.endpoints()
			.stream()
			.filter((endpoint) -> endpoint.open() && endpoint.chain() == null)
			.filter((endpoint) -> hasNoChain(endpoint, inspector))
			.map((endpoint) -> new UnhandledEndpoint(endpoint.method() + " " + endpoint.pattern(), endpoint.handler()))
			.toList();
	}

	private static boolean hasNoChain(EndpointDescription endpoint, SecurityFilterChainInspector inspector) {
		String method = Endpoints.ANY.equals(endpoint.method()) ? "GET" : endpoint.method();
		return inspector.simulate(method, Endpoints.samplePath(endpoint.pattern()), List.of()).chain() == null;
	}

	/**
	 * @param endpoints at least one endpoint
	 * @return a log message that explains the problem and how to fix it
	 */
	public static String message(List<UnhandledEndpoint> endpoints) {
		String examples = endpoints.stream()
			.limit(EXAMPLES)
			.map(UnhandledEndpoint::endpoint)
			.collect(Collectors.joining(", "));
		int more = endpoints.size() - EXAMPLES;
		return "No SecurityFilterChain handles " + examples + ((more > 0) ? " and " + more + " more" : "")
				+ ". Everybody can call these endpoints, without CSRF protection and security headers. Add a last chain without "
				+ "securityMatcher that ends in anyRequest().authenticated().";
	}

}
