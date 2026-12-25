package io.github.nyszyedel.securityinspector;

import java.util.function.Consumer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AuthorizeHttpRequestsConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.NegatedRequestMatcher;
import org.springframework.security.web.util.matcher.RequestHeaderRequestMatcher;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.Mockito.mock;

@ExtendWith(OutputCaptureExtension.class)
class ShadowedRulesTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void findsRulesAfterABroaderOne() {
		run(WrongOrder.class, (inspector) -> {
			assertThat(inspector.shadowedRules())
				.extracting(ShadowedAuthorizationRule::chain, ShadowedAuthorizationRule::pattern,
						(rule) -> rule.rule().access(), (rule) -> rule.shadowedBy().access())
				.containsExactly(tuple("chain", "/api/admin/**", "hasRole('ADMIN')", "authenticated"),
						tuple("chain", "DELETE /api/orders/{id}", "hasRole('ADMIN')", "authenticated"));
			assertThatExceptionOfType(AssertionError.class)
				.isThrownBy(() -> assertThat(inspector).hasNoShadowedRules())
				.withMessageContaining("- hasRole('ADMIN') for /api/admin/** in SecurityFilterChain 'chain' never "
						+ "applies: authenticated for PathPattern [/api/**] comes first");
		});
	}

	@Test
	void findsRulesOutsideOfTheirChain() {
		run(OutsideOfChain.class, (inspector) -> assertThat(inspector.shadowedRules())
			.extracting(ShadowedAuthorizationRule::message)
			.containsExactly("hasRole('ADMIN') for /admin/** in SecurityFilterChain 'apiChain' never applies: the chain "
					+ "only handles PathPattern [/api/**]. Move the rule to the chain that handles these requests."));
	}

	@Test
	void acceptsRulesThatCanApply() {
		run(RightOrder.class, (inspector) -> assertThat(inspector).hasNoShadowedRules());
	}

	@Test
	void warnsAtStartup(CapturedOutput output) {
		this.contextRunner.withUserConfiguration(WrongOrder.class).run((context) -> {
			context.publishEvent(mock(ApplicationReadyEvent.class));
			assertThat(output).contains("hasRole('ADMIN') for /api/admin/**");
		});
		this.contextRunner.withUserConfiguration(WrongOrder.class)
			.withPropertyValues("security-inspector.warn-shadowed-rules=false")
			.run((context) -> assertThat(context).doesNotHaveBean(ShadowedRulesLogger.class));
	}

	private void run(Class<?> configuration, Consumer<SecurityFilterChainInspector> test) {
		this.contextRunner.withUserConfiguration(configuration)
			.run((context) -> test.accept(context.getBean(SecurityFilterChainInspector.class)));
	}

	private static SecurityFilterChain chain(HttpSecurity http,
			Customizer<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry> rules)
			throws Exception {
		return http.authorizeHttpRequests(rules).build();
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class WrongOrder {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return ShadowedRulesTests.chain(http, (requests) -> requests.requestMatchers(pathPattern("/api/**"))
				.authenticated()
				.requestMatchers(pathPattern("/api/admin/**"))
				.hasRole("ADMIN")
				.requestMatchers(pathPattern(HttpMethod.DELETE, "/api/orders/{id}"))
				.hasRole("ADMIN")
				.requestMatchers(pathPattern("/api/same"))
				.authenticated()
				.anyRequest()
				.denyAll());
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class OutsideOfChain {

		@Bean
		@Order(1)
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return ShadowedRulesTests.chain(http.securityMatcher(pathPattern("/api/**")),
					(requests) -> requests.requestMatchers(pathPattern("/admin/**"))
						.hasRole("ADMIN")
						.requestMatchers(pathPattern("/api/orders/**"))
						.hasRole("SALES")
						.anyRequest()
						.authenticated());
		}

		@Bean
		@Order(2)
		SecurityFilterChain tokenChain(HttpSecurity http) throws Exception {
			return ShadowedRulesTests.chain(
					http.securityMatcher(new AndRequestMatcher(pathPattern("/token/**"),
							new RequestHeaderRequestMatcher("Authorization"))),
					(requests) -> requests.requestMatchers(pathPattern("/token/admin/**"))
						.hasRole("ADMIN")
						.anyRequest()
						.authenticated());
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class RightOrder {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return ShadowedRulesTests.chain(http, (requests) -> requests
				.requestMatchers(new AndRequestMatcher(pathPattern("/api/**"),
						new NegatedRequestMatcher(new RequestHeaderRequestMatcher("X-Internal"))))
				.denyAll()
				.requestMatchers(pathPattern("/api/admin/**"))
				.hasRole("ADMIN")
				.requestMatchers(pathPattern(HttpMethod.GET, "/api/orders/**"))
				.permitAll()
				.requestMatchers(pathPattern("/api/orders/{name:[a-z]+}"))
				.hasRole("SUPPORT")
				.requestMatchers(pathPattern("/api/orders/{id}"))
				.hasRole("SALES")
				.requestMatchers(pathPattern("/files/*/**"))
				.permitAll()
				.requestMatchers(pathPattern("/files/**"))
				.authenticated()
				.requestMatchers(pathPattern("/api/**"))
				.authenticated()
				.anyRequest()
				.denyAll());
		}

	}

}
