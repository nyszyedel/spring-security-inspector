package io.github.nyszyedel.securityinspector;

import java.util.function.Consumer;

import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.SessionManagementConfigurer;
import org.springframework.security.config.annotation.web.configurers.SessionManagementConfigurer.SessionFixationConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

class SessionFixationTests {

	@Test
	void findsChainsThatKeepTheSessionId() {
		run(Fixed.class, (inspector) -> {
			assertThat(inspector.sessionFixations()).extracting(SessionFixation::chain)
				.containsExactly("limitedChain", "webChain");
			assertThat(SecurityProblem.SESSION_FIXATION.find(inspector)).last()
				.asString()
				.startsWith("SecurityFilterChain 'webChain' for any request keeps the session id");
			assertThat(inspector).hasNoProblemsExcept(SecurityProblem.SESSION_FIXATION);
		});
	}

	@Test
	void acceptsChainsThatChangeTheIdOrHaveNoSession() {
		run(Protected.class, (inspector) -> assertThat(inspector.sessionFixations()).isEmpty());
	}

	private static void run(Class<?> configuration, Consumer<SecurityFilterChainInspector> test) {
		new WebApplicationContextRunner().withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
			.withUserConfiguration(configuration)
			.run((context) -> test.accept(context.getBean(SecurityFilterChainInspector.class)));
	}

	private static SecurityFilterChain chain(HttpSecurity http, String pattern,
			Customizer<SessionManagementConfigurer<HttpSecurity>> sessions) throws Exception {
		return ((pattern != null) ? http.securityMatcher(pathPattern(pattern)) : http)
			.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
			.formLogin(Customizer.withDefaults())
			.sessionManagement(sessions)
			.build();
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class Fixed {

		@Bean
		@Order(1)
		SecurityFilterChain limitedChain(HttpSecurity http) throws Exception {
			return chain(http, "/limited/**",
					(sessions) -> sessions.sessionFixation(SessionFixationConfigurer::none).maximumSessions(1));
		}

		@Bean
		@Order(2)
		SecurityFilterChain defaultChain(HttpSecurity http) throws Exception {
			return chain(http, "/default/**", Customizer.withDefaults());
		}

		@Bean
		@Order(3)
		SecurityFilterChain webChain(HttpSecurity http) throws Exception {
			return chain(http, null, (sessions) -> sessions.sessionFixation(SessionFixationConfigurer::none));
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class Protected {

		@Bean
		@Order(1)
		SecurityFilterChain newSessionChain(HttpSecurity http) throws Exception {
			return chain(http, "/new/**", (sessions) -> sessions.sessionFixation(SessionFixationConfigurer::newSession));
		}

		@Bean
		@Order(2)
		SecurityFilterChain ownChain(HttpSecurity http) throws Exception {
			return chain(http, "/own/**", (sessions) -> sessions
				.sessionAuthenticationStrategy((authentication, request, response) -> request.changeSessionId()));
		}

		@Bean
		@Order(3)
		SecurityFilterChain statelessChain(HttpSecurity http) throws Exception {
			return chain(http, null, (sessions) -> sessions.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
		}

	}

}
