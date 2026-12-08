package io.github.nyszyedel.securityinspector.test;

import io.github.nyszyedel.securityinspector.SecurityFilterChainInspector;
import io.github.nyszyedel.securityinspector.SecurityInspectorAutoConfiguration;
import org.assertj.core.api.ThrowingConsumer;
import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.web.SecurityFilterChain;

import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;

class SecurityFilterChainInspectorAssertTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void passesWhenNoChainIsShadowed() {
		this.contextRunner.withUserConfiguration(RightOrderConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class)).hasNoShadowedChains());
	}

	@Test
	void listsShadowedChains() {
		this.contextRunner.withUserConfiguration(WrongOrderConfiguration.class)
			.run((context) -> assertThatExceptionOfType(AssertionError.class)
				.isThrownBy(() -> assertThat(context.getBean(SecurityFilterChainInspector.class)).hasNoShadowedChains())
				.withMessageStartingWith("Expected no shadowed chains but found:")
				.withMessageContaining("- SecurityFilterChain 'adminChain' never handles /api/admin/**"));
	}

	@Test
	void passesForChainsInOrder() {
		inspect((inspector) -> assertThat(inspector).hasChainsInOrder("adminChain", "apiChain"));
	}

	@Test
	void ignoresChainsThatAreNotBeans() {
		this.contextRunner.withUserConfiguration(RightOrderConfiguration.class, IgnoringConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class))
				.hasChainsInOrder("adminChain", "apiChain"));
	}

	@Test
	void showsActualOrderWhenOrderDiffers() {
		inspect((inspector) -> assertThatExceptionOfType(AssertionError.class)
			.isThrownBy(() -> assertThat(inspector).hasChainsInOrder("apiChain", "adminChain"))
			.withMessage("Expected chains in order [apiChain, adminChain] but they are tried in order "
					+ "[adminChain, apiChain]"));
	}

	@Test
	void anonymousRequestIsDenied() {
		inspect((inspector) -> assertThat(inspector).request("GET", "/api/orders").isHandledBy("apiChain").isDenied());
	}

	@Test
	void rolesGetPrefix() {
		inspect((inspector) -> {
			assertThat(inspector).request("delete", "/api/admin/users").withRoles("USER").isDenied();
			assertThat(inspector).request("DELETE", "/api/admin/users")
				.withRoles("ROLE_ADMIN")
				.isHandledBy("adminChain")
				.isGranted();
		});
	}

	@Test
	void authoritiesAreUsedAsGiven() {
		inspect((inspector) -> assertThat(inspector).request("DELETE", "/api/admin/users")
			.withAuthorities("SCOPE_read")
			.withRoles("ADMIN")
			.isGranted());
	}

	@Test
	void requestOutsideAllChainsIsNotHandled() {
		inspect((inspector) -> assertThat(inspector).request("GET", "/home").isNotHandled());
	}

	@Test
	void failureNamesRequestAndUser() {
		inspect((inspector) -> assertThatExceptionOfType(AssertionError.class)
			.isThrownBy(() -> assertThat(inspector).request("DELETE", "/api/admin/users").withRoles("USER").isGranted())
			.withMessageStartingWith("Expected DELETE /api/admin/users for a user with [ROLE_USER] to be granted "
					+ "but 'adminChain' (order 0) denies it"));
	}

	private void inspect(ThrowingConsumer<SecurityFilterChainInspector> assertions) {
		this.contextRunner.withUserConfiguration(RightOrderConfiguration.class)
			.run((context) -> assertions.accept(context.getBean(SecurityFilterChainInspector.class)));
	}

	private static SecurityFilterChain chain(HttpSecurity http, String pattern) throws Exception {
		return http.securityMatcher(pathPattern(pattern))
			.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
			.build();
	}

	@Configuration(proxyBeanMethods = false)
	static class IgnoringConfiguration {

		@Bean
		WebSecurityCustomizer ignoreAssets() {
			return (web) -> web.ignoring().requestMatchers(pathPattern("/assets/**"));
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class WrongOrderConfiguration {

		@Bean
		@Order(1)
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return chain(http, "/api/**");
		}

		@Bean
		@Order(2)
		SecurityFilterChain adminChain(HttpSecurity http) throws Exception {
			return chain(http, "/api/admin/**");
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class RightOrderConfiguration {

		@Bean
		@Order(1)
		SecurityFilterChain adminChain(HttpSecurity http) throws Exception {
			return http.securityMatcher(pathPattern("/api/admin/**"))
				.authorizeHttpRequests((requests) -> requests.anyRequest().hasRole("ADMIN"))
				.build();
		}

		@Bean
		@Order(2)
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return chain(http, "/api/**");
		}

	}

}
