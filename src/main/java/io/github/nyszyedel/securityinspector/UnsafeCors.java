package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * A filter chain that accepts the session of a logged-in user for endpoints whose CORS configuration trusts every
 * website, so any page the user visits may read the data of the user.
 *
 * @param chain bean name of the filter chain, or {@code null} if the chain is not a bean
 * @param order position of the chain in the proxy
 * @param endpoint one of the endpoints, for example {@code GET /api/orders}
 */
public record UnsafeCors(String chain, int order, String endpoint) {

	/** An origin no application lists on purpose. */
	private static final String STRANGER = "https://security-inspector.invalid";

	/**
	 * @param sessionChains positions of the chains that accept the session of a logged-in user
	 */
	static List<UnsafeCors> find(SecurityFilterChainInspector inspector, Set<Integer> sessionChains) {
		if (sessionChains.isEmpty()) {
			return List.of();
		}
		Set<Integer> remaining = new HashSet<>(sessionChains);
		List<UnsafeCors> unsafe = new ArrayList<>();
		for (EndpointDescription endpoint : inspector.endpoints()) {
			if (endpoint.open() || endpoint.access().equals("denyAll")) {
				continue;
			}
			String method = endpoint.method().equals("ANY") ? "GET" : endpoint.method();
			String path = Endpoints.samplePath(endpoint.pattern());
			SecurityFilterChainDescription chain = inspector.simulate(method, path, List.of()).chain();
			if (chain != null && remaining.contains(chain.order())
					&& CorsRequest.allowsCookies(inspector.simulateCors(STRANGER, method, path, List.of()))) {
				remaining.remove(chain.order());
				unsafe.add(new UnsafeCors(chain.beanName(), chain.order(), method + " " + endpoint.pattern()));
			}
		}
		return unsafe;
	}

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		return ("%s accepts the session of a logged-in user, and CORS allows every origin together with credentials, for "
				+ "example for %s. Any website the user visits may read the response. List the origins you trust, or "
				+ "remove allowCredentials.")
			.formatted((this.chain != null) ? "SecurityFilterChain '" + this.chain + "'" : "Chain " + this.order,
					this.endpoint);
	}

}
