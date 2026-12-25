package io.github.nyszyedel.securityinspector.test;

import io.github.nyszyedel.securityinspector.SecurityFilterChainDescription;
import io.github.nyszyedel.securityinspector.SecurityRequestSimulation;
import org.assertj.core.api.AbstractAssert;

/**
 * AssertJ assertions for a {@link SecurityRequestSimulation}.
 */
public class SecurityRequestSimulationAssert
		extends AbstractAssert<SecurityRequestSimulationAssert, SecurityRequestSimulation> {

	SecurityRequestSimulationAssert(SecurityRequestSimulation actual) {
		super(actual, SecurityRequestSimulationAssert.class);
	}

	/**
	 * Verifies that the request is handled by the chain with the given bean name.
	 * @param beanName name of the {@code SecurityFilterChain} bean
	 * @return this assertion
	 */
	public SecurityRequestSimulationAssert isHandledBy(String beanName) {
		isNotNull();
		if (this.actual.chain() == null) {
			failWithMessage("Expected %s to be handled by '%s' but no chain matches it", request(), beanName);
		}
		if (!beanName.equals(this.actual.chain().beanName())) {
			failWithMessage("Expected %s to be handled by '%s' but it is handled by %s", request(), beanName,
					chain(this.actual.chain()));
		}
		return this;
	}

	/**
	 * Verifies that no chain matches the request.
	 * @return this assertion
	 */
	public SecurityRequestSimulationAssert isNotHandled() {
		isNotNull();
		if (this.actual.chain() != null) {
			failWithMessage("Expected no chain to handle %s but it is handled by %s", request(),
					chain(this.actual.chain()));
		}
		return this;
	}

	/**
	 * Verifies that the chain's authorization rules grant access.
	 * @return this assertion
	 */
	public SecurityRequestSimulationAssert isGranted() {
		return hasDecision(true);
	}

	/**
	 * Verifies that the chain's authorization rules deny access.
	 * @return this assertion
	 */
	public SecurityRequestSimulationAssert isDenied() {
		return hasDecision(false);
	}

	/**
	 * Verifies that the request is rejected without a CSRF token, even if access is granted.
	 * @return this assertion
	 */
	public SecurityRequestSimulationAssert requiresCsrfToken() {
		return hasCsrfTokenRequired(true);
	}

	/**
	 * Verifies that the request works without a CSRF token, for example the call of a webhook.
	 * @return this assertion
	 */
	public SecurityRequestSimulationAssert requiresNoCsrfToken() {
		return hasCsrfTokenRequired(false);
	}

	private SecurityRequestSimulationAssert hasCsrfTokenRequired(boolean required) {
		isNotNull();
		if (Boolean.TRUE.equals(this.actual.csrfTokenRequired()) != required) {
			failWithMessage("Expected %s to require %s CSRF token but it requires %s", request(), required ? "a" : "no",
					required ? "none" : "one");
		}
		return this;
	}

	private SecurityRequestSimulationAssert hasDecision(boolean granted) {
		isNotNull();
		String expected = granted ? "granted" : "denied";
		if (this.actual.chain() == null) {
			failWithMessage("Expected %s to be %s but no chain matches it", request(), expected);
		}
		if (this.actual.granted() == null) {
			failWithMessage("Expected %s to be %s but %s has no authorization rules", request(), expected,
					chain(this.actual.chain()));
		}
		if (this.actual.granted() != granted) {
			failWithMessage("Expected %s to be %s but %s %s it: %s", request(), expected,
					chain(this.actual.chain()), granted ? "denies" : "grants", this.actual.decision());
		}
		return this;
	}

	private String request() {
		String user = this.actual.authorities().isEmpty() ? "an anonymous user"
				: "a user with " + this.actual.authorities();
		return this.actual.method() + " " + this.actual.path() + " for " + user;
	}

	private static String chain(SecurityFilterChainDescription chain) {
		if (chain.beanName() == null) {
			return "the chain at order " + chain.order() + " (" + chain.requestMatcher() + ")";
		}
		return "'" + chain.beanName() + "' (order " + chain.order() + ")";
	}

}
