package io.github.nyszyedel.securityinspector.actuator;

import io.github.nyszyedel.securityinspector.OpenActuatorEndpoint;
import io.github.nyszyedel.securityinspector.SecurityFilterChainInspector;
import io.github.nyszyedel.securityinspector.SecurityProblemsException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ConfigurableApplicationContext;

import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

@ExtendWith(OutputCaptureExtension.class)
class OpenActuatorEndpointTests {

	@Test
	void findsEndpointsThatHandOutSecrets(CapturedOutput output) {
		try (ConfigurableApplicationContext context = run("health,env,heapdump,loggers")) {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(inspector.openActuatorEndpoints()).extracting(OpenActuatorEndpoint::endpoint)
				.containsExactly("GET /actuator/env", "GET /actuator/heapdump");
			assertThatExceptionOfType(AssertionError.class)
				.isThrownBy(() -> assertThat(inspector).protectsActuatorEndpoints())
				.withMessageContaining("GET /actuator/heapdump hands out the memory");
			assertThat(output).contains("Anonymous users can call sensitive Actuator endpoints: GET /actuator/env shows");
		}
	}

	@Test
	void findsChangesThatNeedNoCsrfToken() {
		try (ConfigurableApplicationContext context = run("loggers", "test.csrf=false")) {
			assertThat(context.getBean(SecurityFilterChainInspector.class).openActuatorEndpoints())
				.extracting(OpenActuatorEndpoint::endpoint)
				.containsExactly("POST /actuator/loggers/{name}");
		}
	}

	@Test
	void acceptsProtectedEndpoints(CapturedOutput output) {
		try (ConfigurableApplicationContext context = run("*", "test.protected=true")) {
			assertThat(context.getBean(SecurityFilterChainInspector.class)).protectsActuatorEndpoints();
			assertThat(output).doesNotContain("sensitive Actuator endpoints");
		}
	}

	@Test
	void staysQuietWhenTurnedOff(CapturedOutput output) {
		try (ConfigurableApplicationContext context = run("env", "security-inspector.warn-open-actuator=false")) {
			assertThat(context.getBean(SecurityFilterChainInspector.class).openActuatorEndpoints()).hasSize(1);
			assertThat(output).doesNotContain("sensitive Actuator endpoints");
		}
	}

	@Test
	void stopsTheStartBeforeTheServerAcceptsRequests(CapturedOutput output) {
		assertThatExceptionOfType(SecurityProblemsException.class)
			.isThrownBy(() -> run("env", "security-inspector.fail-on-problems=true"))
			.withMessageContaining("- Anonymous users can call sensitive Actuator endpoints: GET /actuator/env")
			.withMessageContaining("(security-inspector.warn-open-actuator)");
		assertThat(output).contains("APPLICATION FAILED TO START").doesNotContain("Tomcat started on port");
	}

	@Test
	void startsIfTheProblemIsAccepted() {
		try (ConfigurableApplicationContext context = run("env", "security-inspector.fail-on-problems=true",
				"security-inspector.warn-open-actuator=false", "spring.main.lazy-initialization=true")) {
			assertThat(context.isRunning()).isTrue();
		}
		assertThatExceptionOfType(SecurityProblemsException.class).isThrownBy(
				() -> run("env", "security-inspector.fail-on-problems=true", "spring.main.lazy-initialization=true"));
	}

	private static ConfigurableApplicationContext run(String exposed, String... properties) {
		return new SpringApplicationBuilder(ActuatorApplication.class).web(WebApplicationType.SERVLET)
			.properties("server.port=0", "management.endpoint.heapdump.access=unrestricted",
					"management.endpoints.web.exposure.include=" + exposed)
			.properties(properties)
			.run();
	}

}
