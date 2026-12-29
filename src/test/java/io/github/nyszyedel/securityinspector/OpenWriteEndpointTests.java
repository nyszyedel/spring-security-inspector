package io.github.nyszyedel.securityinspector;

import java.util.function.Consumer;

import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.config.EnableWebFlux;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static org.assertj.core.api.Assertions.assertThat;

class OpenWriteEndpointTests {

	@Test
	void findsChangesThatAWideRuleOpens() {
		run((inspector) -> {
			assertThat(inspector.openWriteEndpoints()).extracting(OpenWriteEndpoint::endpoint)
				.containsExactly("DELETE /api/products/{id}", "PATCH /api/products/{id}", "PUT /plain/{id}");
			assertThat(SecurityProblem.OPEN_WRITE_ENDPOINTS.find(inspector)).singleElement()
				.asString()
				.startsWith("Everybody can change data without a login: DELETE /api/products/{id} because of permitAll for "
						+ "PathPattern [/api/**], PATCH /api/products/{id} because of permitAll for PathPattern [/api/**], "
						+ "PUT /plain/{id} because its chain has no authorizeHttpRequests. Open only");
		});
	}

	@Test
	void findsChangesInWebFluxApplications() {
		new ReactiveWebApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
			.withUserConfiguration(Reactive.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).openWriteEndpoints())
				.extracting(OpenWriteEndpoint::endpoint)
				.containsExactly("DELETE /api/products/{id}", "PATCH /api/products/{id}"));
	}

	private static void run(Consumer<SecurityFilterChainInspector> test) {
		new WebApplicationContextRunner().withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
			.withUserConfiguration(Servlet.class)
			.run((context) -> test.accept(context.getBean(SecurityFilterChainInspector.class)));
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebMvc
	@EnableWebSecurity
	@EnableMethodSecurity
	@Import(ProductController.class)
	static class Servlet {

		@Bean
		WebSecurityCustomizer ignored() {
			return (web) -> web.ignoring().requestMatchers(pathPattern("/ignored/**"));
		}

		@Bean
		@Order(1)
		SecurityFilterChain plainChain(HttpSecurity http) throws Exception {
			return http.securityMatcher(pathPattern("/plain/**")).build();
		}

		@Bean
		@Order(2)
		SecurityFilterChain webChain(HttpSecurity http) throws Exception {
			return http
				.authorizeHttpRequests((requests) -> requests
					.requestMatchers(pathPattern(HttpMethod.DELETE, "/api/newsletter/**"), pathPattern("/api/votes/{id}"))
					.permitAll()
					.requestMatchers(pathPattern("/api/**"))
					.permitAll()
					.anyRequest()
					.authenticated())
				.build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebFlux
	@EnableWebFluxSecurity
	@Import(ProductController.class)
	static class Reactive {

		@Bean
		SecurityWebFilterChain webChain(ServerHttpSecurity http) {
			return http
				.authorizeExchange((exchanges) -> exchanges.pathMatchers(HttpMethod.DELETE, "/api/newsletter/**")
					.permitAll()
					.pathMatchers("/api/votes/{id}")
					.permitAll()
					.pathMatchers("/api/reviews/**")
					.authenticated()
					.pathMatchers("/api/**")
					.permitAll()
					.anyExchange()
					.authenticated())
				.build();
		}

	}

	@RestController
	static class ProductController {

		@GetMapping("/api/products/{id}")
		void show() {
		}

		@PostMapping("/api/products")
		void create() {
		}

		@PatchMapping("/api/products/{id}")
		void change() {
		}

		@DeleteMapping("/api/products/{id}")
		void delete() {
		}

		@DeleteMapping("/api/newsletter/{token}")
		void unsubscribe() {
		}

		@PutMapping("/api/votes/{id}")
		void vote() {
		}

		@PreAuthorize("hasRole('ADMIN')")
		@DeleteMapping("/api/reviews/{id}")
		void deleteReview() {
		}

		@DeleteMapping("/orders/{id}")
		void cancel() {
		}

		@PutMapping("/plain/{id}")
		void plain() {
		}

		@PutMapping("/ignored/{id}")
		void ignored() {
		}

	}

}
