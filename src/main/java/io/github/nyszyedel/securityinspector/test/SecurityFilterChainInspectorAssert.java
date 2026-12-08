package io.github.nyszyedel.securityinspector.test;

import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;

import io.github.nyszyedel.securityinspector.SecurityFilterChainDescription;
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
	 * Verifies that the {@code SecurityFilterChain} beans are tried in exactly this order. Chains that are not
	 * beans, such as those from {@code WebSecurityCustomizer#ignoring()}, are left out.
	 * @param beanNames names of all {@code SecurityFilterChain} beans, first chain first
	 * @return this assertion
	 */
	public SecurityFilterChainInspectorAssert hasChainsInOrder(String... beanNames) {
		isNotNull();
		List<String> actualNames = this.actual.describe()
			.stream()
			.map(SecurityFilterChainDescription::beanName)
			.filter(Objects::nonNull)
			.toList();
		if (!actualNames.equals(List.of(beanNames))) {
			failWithMessage("Expected chains in order %s but they are tried in order %s", List.of(beanNames),
					actualNames);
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
