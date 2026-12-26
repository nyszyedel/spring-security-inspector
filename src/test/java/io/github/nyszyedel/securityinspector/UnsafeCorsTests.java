package io.github.nyszyedel.securityinspector;

import java.util.List;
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
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.Mockito.mock;

@ExtendWith(OutputCaptureExtension.class)
class UnsafeCorsTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void findsSessionsSharedWithEveryWebsite() {
		run(EveryOrigin.class, (inspector) -> {
			assertThat(inspector.unsafeCors()).containsExactly(new UnsafeCors("webChain", 1, "GET /account"));
			assertThatExceptionOfType(AssertionError.class).isThrownBy(() -> assertThat(inspector).hasNoUnsafeCors())
				.withMessageContaining("- SecurityFilterChain 'webChain' accepts the session of a logged-in user");
		});
	}

	@Test
	void findsPatternsThatMatchEveryWebsite() {
		run(EveryHttpsOrigin.class, (inspector) -> assertThat(inspector.unsafeCors()).hasSize(1));
	}

	@Test
	void acceptsKnownOriginsAndRequestsWithoutCookies() {
		run(KnownOrigin.class, (inspector) -> assertThat(inspector).hasNoUnsafeCors());
		run(EveryOriginWithoutCookies.class, (inspector) -> assertThat(inspector).hasNoUnsafeCors());
	}

	@Test
	void warnsAtStartup(CapturedOutput output) {
		this.contextRunner.withUserConfiguration(EveryOrigin.class).run((context) -> {
			context.publishEvent(mock(ApplicationReadyEvent.class));
			assertThat(output).contains("CORS allows every origin together with credentials, for example for GET /account");
		});
		this.contextRunner.withUserConfiguration(EveryOrigin.class)
			.withPropertyValues("security-inspector.warn-unsafe-cors=false")
			.run((context) -> assertThat(context).doesNotHaveBean(UnsafeCorsLogger.class));
	}

	private void run(Class<?> configuration, Consumer<SecurityFilterChainInspector> test) {
		this.contextRunner.withUserConfiguration(configuration)
			.run((context) -> test.accept(context.getBean(SecurityFilterChainInspector.class)));
	}

	private static SecurityFilterChain login(HttpSecurity http, String originPattern, boolean credentials)
			throws Exception {
		return cors(http, originPattern, credentials).formLogin(Customizer.withDefaults())
			.authorizeHttpRequests((requests) -> requests.requestMatchers(pathPattern("/about"))
				.permitAll()
				.anyRequest()
				.authenticated())
			.build();
	}

	private static HttpSecurity cors(HttpSecurity http, String originPattern, boolean credentials) throws Exception {
		CorsConfiguration configuration = new CorsConfiguration();
		configuration.setAllowedOriginPatterns(List.of(originPattern));
		configuration.setAllowCredentials(credentials);
		return http.cors((cors) -> cors.configurationSource((request) -> configuration));
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	@EnableWebMvc
	static class EveryOrigin {

		@Bean
		@Order(1)
		SecurityFilterChain tokenChain(HttpSecurity http) throws Exception {
			return cors(http.securityMatcher(pathPattern("/token/**")), "*", true)
				.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
				.sessionManagement((session) -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.build();
		}

		@Bean
		@Order(2)
		SecurityFilterChain webChain(HttpSecurity http) throws Exception {
			return login(http, "*", true);
		}

		@Bean
		PageController controller() {
			return new PageController();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	@EnableWebMvc
	static class EveryHttpsOrigin {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return login(http, "https://*", true);
		}

		@Bean
		PageController controller() {
			return new PageController();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	@EnableWebMvc
	static class KnownOrigin {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return login(http, "https://*.example.com", true);
		}

		@Bean
		PageController controller() {
			return new PageController();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	@EnableWebMvc
	static class EveryOriginWithoutCookies {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return login(http, "*", false);
		}

		@Bean
		PageController controller() {
			return new PageController();
		}

	}

	@RestController
	static class PageController {

		@GetMapping("/about")
		String about() {
			return "about";
		}

		@GetMapping("/account")
		String account() {
			return "account";
		}

		@GetMapping("/orders")
		String orders() {
			return "orders";
		}

		@GetMapping("/token/orders")
		String tokenOrders() {
			return "orders";
		}

	}

}
