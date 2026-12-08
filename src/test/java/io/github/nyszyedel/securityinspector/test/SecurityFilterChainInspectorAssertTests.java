package io.github.nyszyedel.securityinspector.test;

import io.github.nyszyedel.securityinspector.SecurityFilterChainInspector;
import io.github.nyszyedel.securityinspector.SecurityInspectorAutoConfiguration;
import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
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

	private static SecurityFilterChain chain(HttpSecurity http, String pattern) throws Exception {
		return http.securityMatcher(pathPattern(pattern))
			.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
			.build();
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
			return chain(http, "/api/admin/**");
		}

		@Bean
		@Order(2)
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return chain(http, "/api/**");
		}

	}

}
