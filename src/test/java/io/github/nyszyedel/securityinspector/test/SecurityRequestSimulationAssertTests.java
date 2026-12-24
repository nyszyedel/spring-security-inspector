package io.github.nyszyedel.securityinspector.test;

import java.util.List;

import io.github.nyszyedel.securityinspector.SecurityFilterChainDescription;
import io.github.nyszyedel.securityinspector.SecurityRequestSimulation;
import org.junit.jupiter.api.Test;

import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

class SecurityRequestSimulationAssertTests {

	private static final SecurityFilterChainDescription API_CHAIN = new SecurityFilterChainDescription(0, "apiChain",
			"PathPattern [/api/**]", List.of(), List.of());

	private static final SecurityFilterChainDescription IGNORED_CHAIN = new SecurityFilterChainDescription(0, null,
			"PathPattern [/assets/**]", List.of(), List.of());

	@Test
	void passesForGrantedRequestOfExpectedChain() {
		assertThat(simulation(API_CHAIN, true)).isHandledBy("apiChain").isGranted();
	}

	@Test
	void passesForDeniedRequest() {
		assertThat(simulation(API_CHAIN, false)).isDenied();
	}

	@Test
	void passesForUnhandledRequest() {
		assertThat(simulation(null, null)).isNotHandled();
	}

	@Test
	void namesActualChainWhenHandledByAnotherChain() {
		assertThatExceptionOfType(AssertionError.class)
			.isThrownBy(() -> assertThat(simulation(API_CHAIN, true)).isHandledBy("adminChain"))
			.withMessage("Expected DELETE /api/admin/users for a user with [ROLE_USER] to be handled by "
					+ "'adminChain' but it is handled by 'apiChain' (order 0)");
	}

	@Test
	void describesChainWithoutBeanNameByMatcher() {
		assertThatExceptionOfType(AssertionError.class)
			.isThrownBy(() -> assertThat(simulation(IGNORED_CHAIN, null)).isNotHandled())
			.withMessageEndingWith("handled by the chain at order 0 (PathPattern [/assets/**])");
	}

	@Test
	void failsWhenNoChainMatches() {
		assertThatExceptionOfType(AssertionError.class)
			.isThrownBy(() -> assertThat(simulation(null, null)).isHandledBy("apiChain"))
			.withMessageEndingWith("but no chain matches it");
		assertThatExceptionOfType(AssertionError.class)
			.isThrownBy(() -> assertThat(simulation(null, null)).isDenied())
			.withMessageEndingWith("to be denied but no chain matches it");
	}

	@Test
	void failsWhenChainHasNoAuthorizationRules() {
		assertThatExceptionOfType(AssertionError.class)
			.isThrownBy(() -> assertThat(simulation(API_CHAIN, null)).isGranted())
			.withMessageEndingWith("'apiChain' (order 0) has no authorization rules");
	}

	@Test
	void includesDecisionWhenAccessDiffers() {
		assertThatExceptionOfType(AssertionError.class)
			.isThrownBy(() -> assertThat(simulation(API_CHAIN, true)).isDenied())
			.withMessage("Expected DELETE /api/admin/users for a user with [ROLE_USER] to be denied but "
					+ "'apiChain' (order 0) grants it: AuthorizationDecision [granted=true]");
	}

	@Test
	void describesAnonymousUser() {
		SecurityRequestSimulation anonymous = new SecurityRequestSimulation("GET", "/api/orders", List.of(),
				API_CHAIN, null, false, "AuthorizationDecision [granted=false]");

		assertThatExceptionOfType(AssertionError.class).isThrownBy(() -> assertThat(anonymous).isGranted())
			.withMessageStartingWith("Expected GET /api/orders for an anonymous user to be granted");
	}

	private static SecurityRequestSimulation simulation(SecurityFilterChainDescription chain, Boolean granted) {
		String decision = (granted != null) ? "AuthorizationDecision [granted=" + granted + "]" : null;
		return new SecurityRequestSimulation("DELETE", "/api/admin/users", List.of("ROLE_USER"), chain, null,
				granted, decision);
	}

}
