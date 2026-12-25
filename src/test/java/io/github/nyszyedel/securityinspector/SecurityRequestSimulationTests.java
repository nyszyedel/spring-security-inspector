package io.github.nyszyedel.securityinspector;

import java.util.List;

import io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions;
import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SecurityRequestSimulationTests {

	private final WebApplicationContextRunner baseRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	private final WebApplicationContextRunner contextRunner = this.baseRunner
		.withUserConfiguration(ApiAndWebConfiguration.class);

	@Test
	void anonymousUserIsDeniedOnAuthenticatedPath() {
		SecurityRequestSimulation simulation = simulate("GET", "/api/orders", List.of());

		assertThat(simulation.chain().beanName()).isEqualTo("apiChain");
		assertThat(simulation.granted()).isFalse();
		assertThat(simulation.decision()).isNotBlank();
	}

	@Test
	void authenticatedUserIsGrantedOnAuthenticatedPath() {
		assertThat(simulate("GET", "/api/orders", List.of("ROLE_USER")).granted()).isTrue();
	}

	@Test
	void roleRuleIsEvaluated() {
		assertThat(simulate("DELETE", "/api/admin/users", List.of("ROLE_USER")).granted()).isFalse();
		assertThat(simulate("DELETE", "/api/admin/users", List.of("ROLE_ADMIN")).granted()).isTrue();
	}

	@Test
	void methodSpecificRuleIsEvaluated() {
		assertThat(simulate("GET", "/api/products", List.of()).granted()).isTrue();
		assertThat(simulate("POST", "/api/products", List.of()).granted()).isFalse();
	}

	@Test
	void reportsTheRuleThatApplies() {
		assertThat(simulate("GET", "/api/products", List.of()).rule())
			.isEqualTo(new AuthorizationRuleDescription("PathPattern [GET /api/products]", "permitAll"));
		assertThat(simulate("POST", "/api/products", List.of()).rule())
			.isEqualTo(new AuthorizationRuleDescription("any request", "authenticated"));
	}

	@Test
	void tellsWhetherACsrfTokenIsRequired() {
		this.baseRunner.withUserConfiguration(WebhookConfiguration.class).run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(inspector.simulate("POST", "/orders", List.of()).csrfTokenRequired()).isTrue();
			assertThat(inspector.simulate("GET", "/orders", List.of()).csrfTokenRequired()).isFalse();
			SecurityInspectorAssertions.assertThat(inspector)
				.request("POST", "/webhooks/payment")
				.isGranted()
				.requiresNoCsrfToken();
			assertThatThrownBy(() -> SecurityInspectorAssertions.assertThat(inspector)
				.request("POST", "/orders")
				.requiresNoCsrfToken()).isInstanceOf(AssertionError.class)
				.hasMessage("Expected POST /orders for an anonymous user to require no CSRF token but it requires one");
			assertThat(inspector.simulate("POST", "/api/orders", List.of()).csrfTokenRequired()).isFalse();
		});
		this.baseRunner.withUserConfiguration(ApiOnlyConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class)
				.simulate("POST", "/home", List.of())
				.csrfTokenRequired()).isNull());
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class WebhookConfiguration {

		@Bean
		@Order(1)
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return http.securityMatcher(pathPattern("/api/**"))
				.csrf((csrf) -> csrf.disable())
				.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll())
				.build();
		}

		@Bean
		@Order(2)
		SecurityFilterChain webChain(HttpSecurity http) throws Exception {
			return http.csrf((csrf) -> csrf.ignoringRequestMatchers(pathPattern("/webhooks/**")))
				.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll())
				.build();
		}

	}

	@Test
	void requestOutsideApiFallsThroughToSecondChain() {
		SecurityRequestSimulation simulation = simulate("GET", "/home", List.of());

		assertThat(simulation.chain().order()).isEqualTo(1);
		assertThat(simulation.chain().beanName()).isEqualTo("webChain");
		assertThat(simulation.granted()).isTrue();
	}

	@Test
	void requestWithoutMatchingChainHasNoChain() {
		this.baseRunner.withUserConfiguration(ApiOnlyConfiguration.class).run((context) -> {
			SecurityRequestSimulation simulation = context.getBean(SecurityFilterChainInspector.class)
				.simulate("GET", "/home", List.of());

			assertThat(simulation.chain()).isNull();
			assertThat(simulation.granted()).isNull();
		});
	}

	@Test
	void endpointAddsRolePrefixAndDefaultsToGet() {
		this.contextRunner.withPropertyValues("management.endpoints.web.exposure.include=securityfilterchains")
			.run((context) -> {
				SecurityRequestSimulation simulation = context.getBean(SecurityFilterChainsEndpoint.class)
					.simulate(new String[] { "api", "admin", "users" }, null, "ADMIN, ROLE_USER", "SCOPE_read", null, null);

				assertThat(simulation.method()).isEqualTo("GET");
				assertThat(simulation.path()).isEqualTo("/api/admin/users");
				assertThat(simulation.authorities()).containsExactly("ROLE_ADMIN", "ROLE_USER", "SCOPE_read");
				assertThat(simulation.granted()).isTrue();
			});
	}

	private SecurityRequestSimulation simulate(String method, String path, List<String> authorities) {
		SecurityRequestSimulation[] result = new SecurityRequestSimulation[1];
		this.contextRunner.run((context) -> result[0] = context.getBean(SecurityFilterChainInspector.class)
			.simulate(method, path, authorities));
		return result[0];
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class ApiAndWebConfiguration {

		@Bean
		@Order(1)
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return http.securityMatcher(pathPattern("/api/**"))
				.authorizeHttpRequests((requests) -> requests
					.requestMatchers(pathPattern("/api/admin/**")).hasRole("ADMIN")
					.requestMatchers(pathPattern(HttpMethod.GET, "/api/products")).permitAll()
					.anyRequest().authenticated())
				.httpBasic(Customizer.withDefaults())
				.build();
		}

		@Bean
		@Order(2)
		SecurityFilterChain webChain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll()).build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class ApiOnlyConfiguration {

		@Bean
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return http.securityMatcher(pathPattern("/api/**"))
				.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
				.build();
		}

	}

}
