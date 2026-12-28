package io.github.nyszyedel.securityinspector;

import java.util.List;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

class UnhandledEndpointTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
		.withUserConfiguration(ApiChain.class);

	@Test
	void findsEndpointsOutsideOfEveryChain() {
		this.contextRunner.run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(inspector.unhandledEndpoints()).extracting(UnhandledEndpoint::endpoint)
				.containsExactly("ANY /legacy", "GET /reports");
			assertThatExceptionOfType(AssertionError.class)
				.isThrownBy(() -> assertThat(inspector).hasNoUnhandledEndpoints())
				.withMessageContaining("No SecurityFilterChain handles ANY /legacy, GET /reports. Everybody");
		});
	}

	@Test
	void acceptsChainForAllOtherRequests() {
		this.contextRunner.withUserConfiguration(LastChain.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class)).hasNoUnhandledEndpoints());
	}

	@Test
	void limitsTheMessageToExamples() {
		List<UnhandledEndpoint> endpoints = IntStream.rangeClosed(1, 7)
			.mapToObj((number) -> new UnhandledEndpoint("GET /" + number, "handler"))
			.toList();

		assertThat(UnhandledEndpoint.message(endpoints)).contains("GET /5 and 2 more.").doesNotContain("GET /6");
	}

	@EnableWebMvc
	@EnableWebSecurity
	@EnableMethodSecurity
	@Configuration(proxyBeanMethods = false)
	static class ApiChain {

		@Bean
		@Order(1)
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return http.securityMatcher(pathPattern("/api/**"))
				.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
				.build();
		}

		@Bean
		WebSecurityCustomizer ignoreAssets() {
			return (web) -> web.ignoring().requestMatchers(pathPattern("/ignored"));
		}

		@Bean
		ShopController shopController() {
			return new ShopController();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class LastChain {

		@Bean
		@Order(2)
		SecurityFilterChain lastChain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated()).build();
		}

	}

	@RestController
	static class ShopController {

		@GetMapping("/api/orders")
		void orders() {
		}

		@GetMapping("/reports")
		void reports() {
		}

		@RequestMapping("/legacy")
		void legacy() {
		}

		@GetMapping("/ignored")
		void ignored() {
		}

		@GetMapping("/admin")
		@PreAuthorize("hasRole('ADMIN')")
		public void admin() {
		}

	}

}
