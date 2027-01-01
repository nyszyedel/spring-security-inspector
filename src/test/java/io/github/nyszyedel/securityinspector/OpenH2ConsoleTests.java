package io.github.nyszyedel.securityinspector;

import org.h2.server.web.JakartaWebServlet;
import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

class OpenH2ConsoleTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void findsAnOpenConsole() {
		this.contextRunner.withUserConfiguration(Console.class, OpenConsole.class).run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(inspector.openH2Consoles()).containsExactly(new OpenH2Console("/h2-console/*"));
			assertThat(SecurityProblem.OPEN_H2_CONSOLE.find(inspector)).singleElement()
				.asString()
				.startsWith("Anonymous users can open the H2 console at /h2-console/*.");
			assertThat(inspector).hasNoProblemsExcept(SecurityProblem.OPEN_H2_CONSOLE);
		});
	}

	@Test
	void findsAConsoleWithoutSpringSecurityInFrontOfIt() {
		this.contextRunner.withUserConfiguration(Console.class, OtherChain.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).openH2Consoles()).hasSize(1));
	}

	@Test
	void acceptsAConsoleBehindALogin() {
		this.contextRunner.withUserConfiguration(Console.class, ProtectedConsole.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).openH2Consoles()).isEmpty());
	}

	@Test
	void leavesOutApplicationsWithoutAConsole() {
		this.contextRunner.withUserConfiguration(OpenConsole.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).openH2Consoles()).isEmpty());
	}

	@Configuration(proxyBeanMethods = false)
	static class Console {

		@Bean
		ServletRegistrationBean<JakartaWebServlet> h2Console() {
			return new ServletRegistrationBean<>(new JakartaWebServlet(), "/h2-console/*");
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class OpenConsole {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return http
				.authorizeHttpRequests((requests) -> requests.requestMatchers(pathPattern("/h2-console/**"))
					.permitAll()
					.anyRequest()
					.authenticated())
				.build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class OtherChain {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return http.securityMatcher(pathPattern("/api/**"))
				.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
				.build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class ProtectedConsole {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated()).build();
		}

	}

}
