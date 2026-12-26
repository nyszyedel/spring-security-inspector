package io.github.nyszyedel.securityinspector;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.web.cors.CorsConfiguration;

/**
 * A request that a page from another origin sends with JavaScript, checked in the way Spring's
 * {@code DefaultCorsProcessor} does it.
 */
record CorsRequest(String origin, String method, String path, List<String> headers) {

	private static final Set<String> METHODS_WITHOUT_PREFLIGHT = Set.of("GET", "HEAD", "POST");

	private static final String WITH_COOKIES = "Allowed, also with cookies.";

	static boolean allowsCookies(CorsSimulation simulation) {
		return Boolean.TRUE.equals(simulation.allowed()) && simulation.explanation().equals(WITH_COOKIES);
	}

	/**
	 * Whether the browser asks with an {@code OPTIONS} request first.
	 */
	boolean needsPreflight() {
		return !METHODS_WITHOUT_PREFLIGHT.contains(this.method) || !this.headers.isEmpty();
	}

	/**
	 * The method of the first request that reaches the application.
	 */
	String firstMethod() {
		return needsPreflight() ? "OPTIONS" : this.method;
	}

	Map<String, String> preflightHeaders() {
		return this.headers.isEmpty()
				? Map.of(HttpHeaders.ORIGIN, this.origin, HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, this.method)
				: Map.of(HttpHeaders.ORIGIN, this.origin, HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, this.method,
						HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, String.join(", ", this.headers));
	}

	/**
	 * @param configuration the configuration that applies to the path, or {@code null}
	 */
	CorsSimulation check(CorsConfiguration configuration) {
		if (configuration == null) {
			return blocked("No CORS configuration applies to " + this.path + ".");
		}
		String allowedOrigin;
		try {
			allowedOrigin = configuration.checkOrigin(this.origin);
		}
		catch (IllegalArgumentException ex) {
			return blocked("The allowed origin * cannot be combined with allowCredentials, so every such request fails "
					+ "with an exception. List the origins or use allowedOriginPatterns.");
		}
		if (allowedOrigin == null) {
			return blocked("The origin is not allowed, only " + origins(configuration) + ".");
		}
		if (configuration.checkHttpMethod(HttpMethod.valueOf(this.method)) == null) {
			List<String> methods = configuration.getAllowedMethods();
			return blocked("The method " + this.method + " is not allowed, only "
					+ ((methods != null) ? methods : "GET and HEAD, the default") + ".");
		}
		List<String> rejected = this.headers.stream()
			.filter((header) -> configuration.checkHeaders(List.of(header)) == null)
			.toList();
		if (!rejected.isEmpty()) {
			List<String> allowed = configuration.getAllowedHeaders();
			return blocked("The headers " + rejected + " are not allowed, "
					+ ((allowed != null) ? "only " + allowed : "because allowedHeaders is not set") + ".");
		}
		return result(true, Boolean.TRUE.equals(configuration.getAllowCredentials()) ? WITH_COOKIES
				: "Allowed, but not with cookies, because allowCredentials is not set.");
	}

	CorsSimulation blocked(String explanation) {
		return result(false, explanation);
	}

	CorsSimulation unknown(String explanation) {
		return result(null, explanation);
	}

	/**
	 * @param chain bean name of the chain that rejects the preflight, or {@code null}
	 */
	static String missingSupport(String chain) {
		return ((chain != null) ? "SecurityFilterChain '" + chain + "'" : "The filter chain")
				+ " has no CORS support and rejects the preflight, because browsers send it without credentials. "
				+ "Add http.cors(Customizer.withDefaults()).";
	}

	private CorsSimulation result(Boolean allowed, String explanation) {
		return new CorsSimulation(this.origin, this.headers, allowed, explanation);
	}

	private static List<String> origins(CorsConfiguration configuration) {
		List<String> origins = configuration.getAllowedOrigins();
		List<String> patterns = configuration.getAllowedOriginPatterns();
		if (origins == null) {
			return (patterns != null) ? patterns : List.of();
		}
		return (patterns != null) ? Stream.concat(origins.stream(), patterns.stream()).toList() : origins;
	}

}
