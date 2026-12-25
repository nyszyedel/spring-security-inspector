package io.github.nyszyedel.securityinspector.test;

import java.util.ArrayList;
import java.util.List;

import io.github.nyszyedel.securityinspector.CorsSimulation;
import io.github.nyszyedel.securityinspector.SecurityFilterChainInspector;

/**
 * Describes a request and its user, then asserts what Spring Security would do with it. Every assertion
 * simulates the request with {@link SecurityFilterChainInspector#simulate}; no request is sent.
 * <p>
 * The user is anonymous unless roles or authorities are given.
 */
public class SecurityRequestAssert {

	private final SecurityFilterChainInspector inspector;

	private final String method;

	private final String path;

	private final List<String> authorities;

	SecurityRequestAssert(SecurityFilterChainInspector inspector, String method, String path,
			List<String> authorities) {
		this.inspector = inspector;
		this.method = method;
		this.path = path;
		this.authorities = authorities;
	}

	/**
	 * @param roles roles of the simulated user, {@code ROLE_} is added if missing
	 * @return a new assertion for the same request with these roles added
	 */
	public SecurityRequestAssert withRoles(String... roles) {
		List<String> added = new ArrayList<>(this.authorities);
		for (String role : roles) {
			added.add(role.startsWith("ROLE_") ? role : "ROLE_" + role);
		}
		return new SecurityRequestAssert(this.inspector, this.method, this.path, List.copyOf(added));
	}

	/**
	 * @param authorities authorities of the simulated user, used as they are, for example {@code SCOPE_read}
	 * @return a new assertion for the same request with these authorities added
	 */
	public SecurityRequestAssert withAuthorities(String... authorities) {
		List<String> added = new ArrayList<>(this.authorities);
		added.addAll(List.of(authorities));
		return new SecurityRequestAssert(this.inspector, this.method, this.path, List.copyOf(added));
	}

	/**
	 * @param beanName name of the {@code SecurityFilterChain} bean
	 * @return assertions for the simulated request
	 * @see SecurityRequestSimulationAssert#isHandledBy(String)
	 */
	public SecurityRequestSimulationAssert isHandledBy(String beanName) {
		return simulate().isHandledBy(beanName);
	}

	/**
	 * @return assertions for the simulated request
	 * @see SecurityRequestSimulationAssert#isNotHandled()
	 */
	public SecurityRequestSimulationAssert isNotHandled() {
		return simulate().isNotHandled();
	}

	/**
	 * @return assertions for the simulated request
	 * @see SecurityRequestSimulationAssert#isGranted()
	 */
	public SecurityRequestSimulationAssert isGranted() {
		return simulate().isGranted();
	}

	/**
	 * @return assertions for the simulated request
	 * @see SecurityRequestSimulationAssert#isDenied()
	 */
	public SecurityRequestSimulationAssert isDenied() {
		return simulate().isDenied();
	}

	/**
	 * @return assertions for the simulated request
	 * @see SecurityRequestSimulationAssert#requiresCsrfToken()
	 */
	public SecurityRequestSimulationAssert requiresCsrfToken() {
		return simulate().requiresCsrfToken();
	}

	/**
	 * @return assertions for the simulated request
	 * @see SecurityRequestSimulationAssert#requiresNoCsrfToken()
	 */
	public SecurityRequestSimulationAssert requiresNoCsrfToken() {
		return simulate().requiresNoCsrfToken();
	}

	/**
	 * Verifies that a page from another origin can send the request with JavaScript.
	 * @param origin origin of the page, for example {@code https://shop.example.com}
	 * @param headers headers the page sets, for example {@code Authorization}
	 * @return this assertion
	 */
	public SecurityRequestAssert allowsOrigin(String origin, String... headers) {
		return hasCors(true, origin, headers);
	}

	/**
	 * Verifies that CORS blocks the request of a page from another origin.
	 * @param origin origin of the page, for example {@code https://evil.example.com}
	 * @param headers headers the page sets, for example {@code Authorization}
	 * @return this assertion
	 */
	public SecurityRequestAssert blocksOrigin(String origin, String... headers) {
		return hasCors(false, origin, headers);
	}

	private SecurityRequestAssert hasCors(boolean allowed, String origin, String... headers) {
		CorsSimulation cors = this.inspector.simulateCors(origin, this.method, this.path, List.of(headers));
		if (!Boolean.valueOf(allowed).equals(cors.allowed())) {
			throw new AssertionError("Expected %s %s from %s to be %s by CORS but %s: %s".formatted(this.method, this.path,
					origin, allowed ? "allowed" : "blocked",
					(cors.allowed() == null) ? "it cannot be told" : allowed ? "it is blocked" : "it is allowed",
					cors.explanation()));
		}
		return this;
	}

	private SecurityRequestSimulationAssert simulate() {
		return new SecurityRequestSimulationAssert(this.inspector.simulate(this.method, this.path, this.authorities));
	}

}
