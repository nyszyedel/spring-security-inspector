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
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.Mockito.mock;

@ExtendWith(OutputCaptureExtension.class)
class MissingCsrfProtectionTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void findsChainsThatShareTheSessionOfTheLogin() {
		run(ApiSharesSession.class, (inspector) -> {
			assertThat(inspector.missingCsrfProtection())
				.containsExactly(new MissingCsrfProtection("apiChain", 0, "PathPattern [/api/**]"));
			assertThatExceptionOfType(AssertionError.class)
				.isThrownBy(() -> assertThat(inspector).protectsSessionsAgainstCsrf())
				.withMessageContaining("- SecurityFilterChain 'apiChain' for PathPattern [/api/**] accepts the session");
		});
	}

	@Test
	void acceptsStatelessLogin() {
		run(StatelessLogin.class, (inspector) -> assertThat(inspector).protectsSessionsAgainstCsrf());
	}

	@Test
	void acceptsBasicAuthenticationWithoutLoginPage() {
		run(OnlyBasic.class, (inspector) -> assertThat(inspector).protectsSessionsAgainstCsrf());
	}

	@Test
	void warnsAtStartup(CapturedOutput output) {
		this.contextRunner.withUserConfiguration(ApiSharesSession.class).run((context) -> {
			context.publishEvent(mock(ApplicationReadyEvent.class));
			assertThat(output).contains("does not check CSRF tokens");
		});
		this.contextRunner.withUserConfiguration(ApiSharesSession.class)
			.withPropertyValues("security-inspector.warn-missing-csrf=false")
			.run((context) -> assertThat(context).doesNotHaveBean(MissingCsrfLogger.class));
	}

	private void run(Class<?> configuration, Consumer<SecurityFilterChainInspector> test) {
		this.contextRunner.withUserConfiguration(configuration)
			.run((context) -> test.accept(context.getBean(SecurityFilterChainInspector.class)));
	}

	private static HttpSecurity authenticated(HttpSecurity http) throws Exception {
		return http.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated());
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class ApiSharesSession {

		@Bean
		@Order(1)
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return authenticated(http.securityMatcher(pathPattern("/api/**"))).csrf(AbstractHttpConfigurer::disable)
				.build();
		}

		@Bean
		@Order(2)
		SecurityFilterChain tokenChain(HttpSecurity http) throws Exception {
			return authenticated(http.securityMatcher(pathPattern("/token/**"))).csrf(AbstractHttpConfigurer::disable)
				.sessionManagement((session) -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.build();
		}

		@Bean
		@Order(3)
		SecurityFilterChain webhookChain(HttpSecurity http) throws Exception {
			return http.securityMatcher(pathPattern("/webhooks/**"))
				.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll())
				.csrf(AbstractHttpConfigurer::disable)
				.build();
		}

		@Bean
		@Order(4)
		SecurityFilterChain webChain(HttpSecurity http) throws Exception {
			return authenticated(http).formLogin(Customizer.withDefaults()).build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class StatelessLogin {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return authenticated(http).formLogin(Customizer.withDefaults())
				.csrf(AbstractHttpConfigurer::disable)
				.sessionManagement((session) -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class OnlyBasic {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return authenticated(http).httpBasic(Customizer.withDefaults()).csrf(AbstractHttpConfigurer::disable).build();
		}

	}

}
