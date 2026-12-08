package io.github.nyszyedel.securityinspector.test;

import java.util.List;
import java.util.stream.Collectors;

import io.github.nyszyedel.securityinspector.SecurityFilterChainInspector;
import io.github.nyszyedel.securityinspector.ShadowedSecurityFilterChain;
import org.assertj.core.api.AbstractAssert;

/**
 * AssertJ assertions for the filter chains seen by a {@link SecurityFilterChainInspector}.
 */
public class SecurityFilterChainInspectorAssert
		extends AbstractAssert<SecurityFilterChainInspectorAssert, SecurityFilterChainInspector> {

	SecurityFilterChainInspectorAssert(SecurityFilterChainInspector actual) {
		super(actual, SecurityFilterChainInspectorAssert.class);
	}

	/**
	 * Verifies that every chain can be reached, so no chain is shadowed by an earlier one.
	 * @return this assertion
	 * @see SecurityFilterChainInspector#shadowedChains()
	 */
	public SecurityFilterChainInspectorAssert hasNoShadowedChains() {
		isNotNull();
		List<ShadowedSecurityFilterChain> shadowed = this.actual.shadowedChains();
		if (!shadowed.isEmpty()) {
			failWithMessage("Expected no shadowed chains but found:%n%s", shadowed.stream()
				.map((chain) -> "- " + chain.message())
				.collect(Collectors.joining(System.lineSeparator())));
		}
		return this;
	}

	/**
	 * Starts assertions for a request, made by an anonymous user unless roles or authorities are added.
	 * @param method HTTP method, for example {@code DELETE}
	 * @param path request path without context path, for example {@code /api/admin/users}
	 * @return assertions for the request
	 */
	public SecurityRequestAssert request(String method, String path) {
		isNotNull();
		return new SecurityRequestAssert(this.actual, method.toUpperCase(), path, List.of());
	}

}
