package io.github.nyszyedel.securityinspector;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ClassPathResource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

@ExtendWith(OutputCaptureExtension.class)
class SecurityProblemsTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
		.withUserConfiguration(BrokenInspector.class);

	@Test
	void doesNotStopTheApplicationIfACheckFails(CapturedOutput output) {
		this.contextRunner.run((context) -> {
			context.publishEvent(mock(ApplicationReadyEvent.class));
			assertThat(output).contains(Arrays.stream(SecurityProblem.values())
				.map((problem) -> "Set " + problem.property() + "=false to skip this check.")
				.toList());
		});
	}

	@ParameterizedTest
	@EnumSource
	void everyCheckCanBeTurnedOff(SecurityProblem problem, CapturedOutput output) {
		this.contextRunner.withPropertyValues(problem.property() + "=false").run((context) -> {
			context.publishEvent(mock(ApplicationReadyEvent.class));
			assertThat(output).contains("to skip this check").doesNotContain(problem.property());
		});
	}

	@ParameterizedTest
	@EnumSource
	void editorsKnowTheProperty(SecurityProblem problem) throws Exception {
		assertThat(new ClassPathResource("META-INF/spring-configuration-metadata.json")
			.getContentAsString(StandardCharsets.UTF_8)).contains("\"" + problem.property() + "\"");
	}

	@Configuration(proxyBeanMethods = false)
	static class BrokenInspector {

		@Bean
		SecurityFilterChainInspector brokenInspector() {
			return mock(SecurityFilterChainInspector.class, (invocation) -> {
				throw new IllegalStateException("broken");
			});
		}

	}

}
