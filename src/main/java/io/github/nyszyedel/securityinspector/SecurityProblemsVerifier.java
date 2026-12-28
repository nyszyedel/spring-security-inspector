package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;

import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.core.env.Environment;

/**
 * Stops the start of an application that has a {@link SecurityProblem}, before it accepts requests.
 */
class SecurityProblemsVerifier implements SmartInitializingSingleton {

	private final SecurityFilterChainInspector inspector;

	private final Environment environment;

	SecurityProblemsVerifier(SecurityFilterChainInspector inspector, Environment environment) {
		this.inspector = inspector;
		this.environment = environment;
	}

	@Override
	public void afterSingletonsInstantiated() {
		List<String> messages = new ArrayList<>();
		for (SecurityProblem problem : SecurityProblem.values()) {
			if (this.environment.getProperty(problem.property(), Boolean.class, true)) {
				problem.find(this.inspector)
					.forEach((message) -> messages.add(message + " (" + problem.property() + ")"));
			}
		}
		if (!messages.isEmpty()) {
			throw new SecurityProblemsException(messages);
		}
	}

}
