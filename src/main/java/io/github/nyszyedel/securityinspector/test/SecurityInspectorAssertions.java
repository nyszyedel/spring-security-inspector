package io.github.nyszyedel.securityinspector.test;

import io.github.nyszyedel.securityinspector.SecurityFilterChainInspector;
import io.github.nyszyedel.securityinspector.SecurityRequestSimulation;

/**
 * Entry point for AssertJ assertions on the security setup. Needs {@code org.assertj:assertj-core} on the
 * classpath, which {@code spring-boot-starter-test} already brings.
 */
public final class SecurityInspectorAssertions {

	private SecurityInspectorAssertions() {
	}

	/**
	 * @param inspector the inspector bean of the application under test
	 * @return assertions for the application's filter chains
	 */
	public static SecurityFilterChainInspectorAssert assertThat(SecurityFilterChainInspector inspector) {
		return new SecurityFilterChainInspectorAssert(inspector);
	}

	/**
	 * @param simulation result of {@code SecurityFilterChainInspector#simulate}
	 * @return assertions for the simulated request
	 */
	public static SecurityRequestSimulationAssert assertThat(SecurityRequestSimulation simulation) {
		return new SecurityRequestSimulationAssert(simulation);
	}

}
