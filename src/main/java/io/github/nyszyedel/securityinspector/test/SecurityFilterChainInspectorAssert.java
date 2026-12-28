package io.github.nyszyedel.securityinspector.test;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;

import io.github.nyszyedel.securityinspector.EndpointDescription;
import io.github.nyszyedel.securityinspector.HiddenErrors;
import io.github.nyszyedel.securityinspector.MissingCsrfProtection;
import io.github.nyszyedel.securityinspector.OpenActuatorEndpoint;
import io.github.nyszyedel.securityinspector.SecurityFilterChainDescription;
import io.github.nyszyedel.securityinspector.SecurityFilterChainInspector;
import io.github.nyszyedel.securityinspector.SecurityProblem;
import io.github.nyszyedel.securityinspector.ShadowedAuthorizationRule;
import io.github.nyszyedel.securityinspector.ShadowedSecurityFilterChain;
import io.github.nyszyedel.securityinspector.UnhandledEndpoint;
import io.github.nyszyedel.securityinspector.UnsafeCors;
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
	 * Verifies that no check of the inspector finds a problem, and lists all of them otherwise.
	 * @return this assertion
	 * @see SecurityProblem
	 */
	public SecurityFilterChainInspectorAssert hasNoProblems() {
		return hasNoProblemsExcept();
	}

	/**
	 * Verifies that no check of the inspector finds a problem, and lists all of them otherwise.
	 * @param accepted kinds of problems that are fine in this application
	 * @return this assertion
	 */
	public SecurityFilterChainInspectorAssert hasNoProblemsExcept(SecurityProblem... accepted) {
		isNotNull();
		List<SecurityProblem> skipped = List.of(accepted);
		List<String> problems = Arrays.stream(SecurityProblem.values())
			.filter((problem) -> !skipped.contains(problem))
			.flatMap((problem) -> problem.find(this.actual).stream().map((message) -> "- " + problem + ": " + message))
			.toList();
		if (!problems.isEmpty()) {
			failWithMessage("Expected no security problems but found:%n%s",
					String.join(System.lineSeparator(), problems));
		}
		return this;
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
	 * Verifies that every authorization rule can apply, so no rule comes after one that matches the same requests.
	 * @return this assertion
	 * @see SecurityFilterChainInspector#shadowedRules()
	 */
	public SecurityFilterChainInspectorAssert hasNoShadowedRules() {
		isNotNull();
		List<ShadowedAuthorizationRule> shadowed = this.actual.shadowedRules();
		if (!shadowed.isEmpty()) {
			failWithMessage("Expected no shadowed rules but found:%n%s", shadowed.stream()
				.map((rule) -> "- " + rule.message())
				.collect(Collectors.joining(System.lineSeparator())));
		}
		return this;
	}

	/**
	 * Verifies that no chain shares the session of a logged-in user with every website through CORS.
	 * @return this assertion
	 * @see SecurityFilterChainInspector#unsafeCors()
	 */
	public SecurityFilterChainInspectorAssert hasNoUnsafeCors() {
		isNotNull();
		List<UnsafeCors> unsafe = this.actual.unsafeCors();
		if (!unsafe.isEmpty()) {
			failWithMessage("Expected CORS to allow credentials only for known origins but found:%n%s", unsafe.stream()
				.map((chain) -> "- " + chain.message())
				.collect(Collectors.joining(System.lineSeparator())));
		}
		return this;
	}

	/**
	 * Verifies that every chain that accepts the session of a logged-in user checks CSRF tokens.
	 * @return this assertion
	 * @see SecurityFilterChainInspector#missingCsrfProtection()
	 */
	public SecurityFilterChainInspectorAssert protectsSessionsAgainstCsrf() {
		isNotNull();
		List<MissingCsrfProtection> missing = this.actual.missingCsrfProtection();
		if (!missing.isEmpty()) {
			failWithMessage("Expected every session to be protected against CSRF but found:%n%s", missing.stream()
				.map((chain) -> "- " + chain.message())
				.collect(Collectors.joining(System.lineSeparator())));
		}
		return this;
	}

	/**
	 * Verifies that a filter chain handles every endpoint.
	 * @return this assertion
	 * @see SecurityFilterChainInspector#unhandledEndpoints()
	 */
	public SecurityFilterChainInspectorAssert hasNoUnhandledEndpoints() {
		isNotNull();
		List<UnhandledEndpoint> unhandled = this.actual.unhandledEndpoints();
		if (!unhandled.isEmpty()) {
			failWithMessage("Expected a chain for every endpoint but: %s", UnhandledEndpoint.message(unhandled));
		}
		return this;
	}

	/**
	 * Verifies that anonymous users cannot call Actuator endpoints that hand out secrets or change the application.
	 * @return this assertion
	 * @see SecurityFilterChainInspector#openActuatorEndpoints()
	 */
	public SecurityFilterChainInspectorAssert protectsActuatorEndpoints() {
		isNotNull();
		List<OpenActuatorEndpoint> open = this.actual.openActuatorEndpoints();
		if (!open.isEmpty()) {
			failWithMessage("Expected sensitive Actuator endpoints to be protected but: %s",
					OpenActuatorEndpoint.message(open));
		}
		return this;
	}

	/**
	 * Verifies that anonymous users see the real errors of open endpoints and not a 401, a 403 or the login page.
	 * @return this assertion
	 * @see SecurityFilterChainInspector#hiddenErrors()
	 */
	public SecurityFilterChainInspectorAssert showsErrorsOfOpenEndpoints() {
		isNotNull();
		HiddenErrors hidden = this.actual.hiddenErrors();
		if (hidden != null) {
			failWithMessage("Expected the error page to be open but %s", hidden.message());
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
	 * Verifies that an anonymous user can call no endpoint except the given ones, so a new endpoint cannot become
	 * public unnoticed.
	 * @param allowed path patterns of endpoints that may be open, as they are written in the mapping, for example
	 *                {@code /api/products}, or with an HTTP method, for example {@code GET /api/products}
	 * @return this assertion
	 * @see SecurityFilterChainInspector#endpoints()
	 */
	public SecurityFilterChainInspectorAssert hasNoOpenEndpointsExcept(String... allowed) {
		isNotNull();
		List<String> expected = List.of(allowed);
		List<EndpointDescription> open = this.actual.endpoints()
			.stream()
			.filter(EndpointDescription::open)
			.filter((endpoint) -> !expected.contains(endpoint.pattern())
					&& !expected.contains(endpoint.method() + " " + endpoint.pattern()))
			.toList();
		if (!open.isEmpty()) {
			failWithMessage("Expected these endpoints to need authentication but anonymous users can call them:%n%s",
					open.stream()
						.map((endpoint) -> "- " + endpoint.method() + " " + endpoint.pattern() + " (" + endpoint.access()
								+ "), handled by " + endpoint.handler())
						.collect(Collectors.joining(System.lineSeparator())));
		}
		return this;
	}

	/**
	 * Verifies that every endpoint requires what the given file says. A new, removed or changed endpoint fails the
	 * test until the file is updated, so each change of the access rules shows up in the code review.
	 * <p>
	 * The file is created if it does not exist, which fails the test once. To accept a change run the tests with
	 * {@code -Dsecurity-inspector.update-snapshot=true}.
	 * @param file snapshot to compare with, for example {@code Path.of("src/test/resources/security-snapshot.txt")}
	 * @return this assertion
	 * @see SecurityFilterChainInspector#endpoints()
	 */
	public SecurityFilterChainInspectorAssert matchesSnapshot(Path file) {
		isNotNull();
		EndpointSnapshot snapshot = new EndpointSnapshot(file, this.actual.endpoints());
		if (Boolean.getBoolean(EndpointSnapshot.UPDATE_PROPERTY)) {
			snapshot.write();
			return this;
		}
		if (snapshot.isMissing()) {
			snapshot.write();
			failWithMessage("Created the snapshot %s. Review and commit it, then run the test again.", file);
		}
		List<String> differences = snapshot.differences();
		if (!differences.isEmpty()) {
			failWithMessage(
					"The endpoints do not match the snapshot %s:%n%s%n%nIf the change is intended, run the tests with"
							+ " -D%s=true and commit the file.",
					file, String.join(System.lineSeparator(), differences), EndpointSnapshot.UPDATE_PROPERTY);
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
