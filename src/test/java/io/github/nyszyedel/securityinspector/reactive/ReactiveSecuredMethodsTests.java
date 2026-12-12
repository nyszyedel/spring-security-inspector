package io.github.nyszyedel.securityinspector.reactive;

import java.util.List;

import io.github.nyszyedel.securityinspector.SecuredMethodDescription;
import io.github.nyszyedel.securityinspector.SecurityFilterChainInspector;
import io.github.nyszyedel.securityinspector.SecurityInspectorAutoConfiguration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import reactor.core.publisher.Mono;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableReactiveMethodSecurity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.Mockito.mock;

@ExtendWith(OutputCaptureExtension.class)
class ReactiveSecuredMethodsTests {

	private final ReactiveWebApplicationContextRunner contextRunner = new ReactiveWebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
		.withUserConfiguration(ServicesConfiguration.class);

	@Test
	void reactiveMethodSecurityChecksOnlyPrePostAnnotations() {
		this.contextRunner.withUserConfiguration(ReactiveMethodSecurityConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).securedMethods())
				.extracting(SecuredMethodDescription::method, SecuredMethodDescription::ignoredAnnotations)
				.containsExactly(tuple("delete(Long)", List.of()),
						tuple("promote(Long)", List.of("@Secured({\"ROLE_ADMIN\"})"))));
	}

	@Test
	void logsReactiveAdvice(CapturedOutput output) {
		this.contextRunner.run((context) -> context.publishEvent(mock(ApplicationReadyEvent.class)));

		assertThat(output)
			.contains("@PreAuthorize(\"hasRole('ADMIN')\") on userService.delete(Long) is not checked. "
					+ "Add @EnableReactiveMethodSecurity to a configuration class.")
			.contains("@Secured({\"ROLE_ADMIN\"}) on userService.promote(Long) is not checked. "
					+ "Reactive method security only checks @PreAuthorize, @PostAuthorize, @PreFilter and @PostFilter.");
	}

	static class UserService {

		@PreAuthorize("hasRole('ADMIN')")
		public Mono<Void> delete(Long id) {
			return Mono.empty();
		}

		@Secured("ROLE_ADMIN")
		public Mono<Void> promote(Long id) {
			return Mono.empty();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class ServicesConfiguration {

		@Bean
		UserService userService() {
			return new UserService();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableReactiveMethodSecurity
	static class ReactiveMethodSecurityConfiguration {

	}

}
