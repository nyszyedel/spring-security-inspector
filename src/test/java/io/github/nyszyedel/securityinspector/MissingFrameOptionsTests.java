package io.github.nyszyedel.securityinspector;

import java.util.function.Consumer;

import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.ReactiveAuthenticationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer.FrameOptionsConfig;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.StaticHeadersWriter;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatchers;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class MissingFrameOptionsTests {

	private static final String POLICY = "default-src 'self'; frame-ancestors 'self' https://partner.example";

	@Test
	void findsChainsWithoutTheHeader() {
		run(Framed.class, (inspector) -> {
			assertThat(inspector.missingFrameOptions()).extracting(MissingFrameOptions::chain)
				.containsExactly("noHeadersChain", "reportOnlyChain", "webChain");
			assertThat(SecurityProblem.MISSING_FRAME_OPTIONS.find(inspector)).last()
				.asString()
				.startsWith("SecurityFilterChain 'webChain' for any request accepts the session of a logged-in user");
			assertThat(inspector).hasNoProblemsExcept(SecurityProblem.MISSING_FRAME_OPTIONS);
		});
	}

	@Test
	void acceptsChainsThatForbidFrames() {
		run(Protected.class, (inspector) -> assertThat(inspector).hasNoProblems());
	}

	@Test
	void findsWebFluxChainsWithoutTheHeader() {
		new ReactiveWebApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
			.withUserConfiguration(Reactive.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).missingFrameOptions())
				.extracting(MissingFrameOptions::chain)
				.containsExactly("noHeadersChain", "framedChain"));
	}

	private static void run(Class<?> configuration, Consumer<SecurityFilterChainInspector> test) {
		new WebApplicationContextRunner().withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
			.withUserConfiguration(configuration)
			.run((context) -> test.accept(context.getBean(SecurityFilterChainInspector.class)));
	}

	private static SecurityFilterChain chain(HttpSecurity http, String pattern,
			Customizer<HeadersConfigurer<HttpSecurity>> headers) throws Exception {
		return ((pattern != null) ? http.securityMatcher(pathPattern(pattern)) : http)
			.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
			.formLogin(Customizer.withDefaults())
			.headers(headers)
			.build();
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class Framed {

		@Bean
		@Order(1)
		SecurityFilterChain noHeadersChain(HttpSecurity http) throws Exception {
			return chain(http, "/plain/**", AbstractHttpConfigurer::disable);
		}

		@Bean
		@Order(2)
		SecurityFilterChain reportOnlyChain(HttpSecurity http) throws Exception {
			return chain(http, "/report/**", (headers) -> headers.frameOptions(FrameOptionsConfig::disable)
				.contentSecurityPolicy((policy) -> policy.policyDirectives(POLICY).reportOnly()));
		}

		@Bean
		@Order(3)
		SecurityFilterChain webChain(HttpSecurity http) throws Exception {
			return chain(http, null, (headers) -> headers.frameOptions(FrameOptionsConfig::disable)
				.contentSecurityPolicy((policy) -> policy.policyDirectives("default-src 'self'")));
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class Protected {

		@Bean
		@Order(1)
		SecurityFilterChain policyChain(HttpSecurity http) throws Exception {
			return chain(http, "/policy/**", (headers) -> headers.frameOptions(FrameOptionsConfig::disable)
				.contentSecurityPolicy((policy) -> policy.policyDirectives(POLICY)));
		}

		@Bean
		@Order(2)
		SecurityFilterChain ownWriterChain(HttpSecurity http) throws Exception {
			return chain(http, "/own/**", (headers) -> headers.frameOptions(FrameOptionsConfig::disable)
				.addHeaderWriter(new StaticHeadersWriter("X-Frame-Options", "DENY")));
		}

		@Bean
		@Order(3)
		SecurityFilterChain tokenChain(HttpSecurity http) throws Exception {
			return http.securityMatcher(pathPattern("/token/**"))
				.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
				.sessionManagement((session) -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.headers(AbstractHttpConfigurer::disable)
				.build();
		}

		@Bean
		@Order(4)
		SecurityFilterChain webChain(HttpSecurity http) throws Exception {
			return chain(http, null, (headers) -> headers.frameOptions(FrameOptionsConfig::sameOrigin));
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebFluxSecurity
	static class Reactive {

		@Bean
		ReactiveAuthenticationManager authenticationManager() {
			return mock(ReactiveAuthenticationManager.class);
		}

		@Bean
		@Order(1)
		SecurityWebFilterChain noHeadersChain(ServerHttpSecurity http) {
			return chain(http, "/plain/**", ServerHttpSecurity.HeaderSpec::disable);
		}

		@Bean
		@Order(2)
		SecurityWebFilterChain framedChain(ServerHttpSecurity http) {
			return chain(http, "/framed/**",
					(headers) -> headers.frameOptions(ServerHttpSecurity.HeaderSpec.FrameOptionsSpec::disable));
		}

		@Bean
		@Order(3)
		SecurityWebFilterChain policyChain(ServerHttpSecurity http) {
			return chain(http, "/policy/**",
					(headers) -> headers.frameOptions(ServerHttpSecurity.HeaderSpec.FrameOptionsSpec::disable)
						.contentSecurityPolicy((policy) -> policy.policyDirectives(POLICY)));
		}

		@Bean
		@Order(4)
		SecurityWebFilterChain defaultChain(ServerHttpSecurity http) {
			return chain(http, "/**", Customizer.withDefaults());
		}

		private static SecurityWebFilterChain chain(ServerHttpSecurity http, String pattern,
				Customizer<ServerHttpSecurity.HeaderSpec> headers) {
			return http
				.securityMatcher(ServerWebExchangeMatchers
					.pathMatchers(pattern))
				.authorizeExchange((exchanges) -> exchanges.anyExchange().authenticated())
				.formLogin(Customizer.withDefaults())
				.headers(headers)
				.build();
		}

	}

}
