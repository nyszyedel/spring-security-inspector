package io.github.nyszyedel.securityinspector;

import java.util.List;

import io.micrometer.observation.ObservationRegistry;
import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.expression.WebExpressionAuthorizationManager;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static org.assertj.core.api.Assertions.assertThat;

class AuthorizationRulesTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void describesRulesInOrder() {
		this.contextRunner.withUserConfiguration(RulesConfiguration.class).run((context) -> {
			List<AuthorizationRuleDescription> rules = context.getBean(SecurityFilterChainInspector.class)
				.describe()
				.get(0)
				.authorizationRules();

			assertThat(rules).containsExactly(rule("PathPattern [/public/**]", "permitAll"),
					rule("PathPattern [GET /api/products]", "permitAll"),
					rule("PathPattern [/admin/**]", "hasRole('ADMIN')"),
					rule("PathPattern [/ops/**]", "hasAnyRole('OPS', 'SRE')"),
					rule("PathPattern [/reports/**]", "hasAuthority('SCOPE_reports')"),
					rule("PathPattern [/mixed/**]", "hasAnyAuthority('ROLE_OPS', 'SCOPE_ops')"),
					rule("PathPattern [/local/**]", "hasIpAddress('127.0.0.1')"),
					rule("PathPattern [/fresh/**]", "fullyAuthenticated"),
					rule("PathPattern [/remember/**]", "rememberMe"),
					rule("PathPattern [/login/**]", "anonymous"),
					rule("PathPattern [/never/**]", "denyAll"), rule("any request", "authenticated"));
		});
	}

	@Test
	void readsRulesBehindObservation() {
		this.contextRunner.withUserConfiguration(RulesConfiguration.class)
			.withBean(ObservationRegistry.class, ObservationRegistry::create)
			.run((context) -> assertThat(
					context.getBean(SecurityFilterChainInspector.class).describe().get(0).authorizationRules())
				.hasSize(12));
	}

	@Test
	void chainWithoutAuthorizationHasNoRules() {
		this.contextRunner.withUserConfiguration(NoRulesConfiguration.class)
			.run((context) -> assertThat(
					context.getBean(SecurityFilterChainInspector.class).describe().get(0).authorizationRules())
				.isEmpty());
	}

	@Test
	void unknownManagerIsDescribedByClassName() {
		assertThat(AuthorizationRules.access(new Object())).isEqualTo("Object");
	}

	private static AuthorizationRuleDescription rule(String requestMatcher, String access) {
		return new AuthorizationRuleDescription(requestMatcher, access);
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class RulesConfiguration {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests((requests) -> requests.requestMatchers(pathPattern("/public/**"))
				.permitAll()
				.requestMatchers(pathPattern(HttpMethod.GET, "/api/products"))
				.permitAll()
				.requestMatchers(pathPattern("/admin/**"))
				.hasRole("ADMIN")
				.requestMatchers(pathPattern("/ops/**"))
				.hasAnyRole("OPS", "SRE")
				.requestMatchers(pathPattern("/reports/**"))
				.hasAuthority("SCOPE_reports")
				.requestMatchers(pathPattern("/mixed/**"))
				.hasAnyAuthority("SCOPE_ops", "ROLE_OPS")
				.requestMatchers(pathPattern("/local/**"))
				.access(new WebExpressionAuthorizationManager("hasIpAddress('127.0.0.1')"))
				.requestMatchers(pathPattern("/fresh/**"))
				.fullyAuthenticated()
				.requestMatchers(pathPattern("/remember/**"))
				.rememberMe()
				.requestMatchers(pathPattern("/login/**"))
				.anonymous()
				.requestMatchers(pathPattern("/never/**"))
				.denyAll()
				.anyRequest()
				.authenticated()).build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class NoRulesConfiguration {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return http.build();
		}

	}

}
