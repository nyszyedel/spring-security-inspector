package io.github.nyszyedel.securityinspector;

import java.util.List;

import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityInspectorAutoConfigurationTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void describesChainsInProxyOrder() {
		this.contextRunner.withUserConfiguration(TwoChainsConfiguration.class).run((context) -> {
			List<SecurityFilterChainDescription> chains = context.getBean(SecurityFilterChainInspector.class)
				.describe();

			assertThat(chains).extracting(SecurityFilterChainDescription::order).containsExactly(0, 1);
			assertThat(chains).extracting(SecurityFilterChainDescription::beanName)
				.containsExactly("apiChain", "defaultChain");
			assertThat(chains.get(0).requestMatcher()).contains("/api/**");
			assertThat(chains.get(0).filters()).contains(BasicAuthenticationFilter.class.getName());
			assertThat(chains.get(1).requestMatcher()).contains("any request");
			assertThat(chains.get(1).filters()).doesNotContain(BasicAuthenticationFilter.class.getName());
		});
	}

	@Test
	void describesIgnoredRequestsAsChainWithoutBeanName() {
		this.contextRunner.withUserConfiguration(IgnoringConfiguration.class).run((context) -> {
			List<SecurityFilterChainDescription> chains = context.getBean(SecurityFilterChainInspector.class)
				.describe();

			assertThat(chains).hasSize(2);
			assertThat(chains.get(0).beanName()).isNull();
			assertThat(chains.get(0).requestMatcher()).contains("/static/**");
			assertThat(chains.get(0).filters()).isEmpty();
			assertThat(chains.get(1).beanName()).isEqualTo("defaultChain");
		});
	}

	@Test
	void describesChainsWithDebugEnabled() {
		this.contextRunner.withUserConfiguration(DebugConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).describe())
				.singleElement()
				.extracting(SecurityFilterChainDescription::beanName)
				.isEqualTo("defaultChain"));
	}

	@Test
	void returnsEmptyListWithoutSpringSecuritySetup() {
		this.contextRunner
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).describe()).isEmpty());
	}

	@Test
	void backsOffWithoutSpringSecurityOnClasspath() {
		this.contextRunner.withClassLoader(new FilteredClassLoader("org.springframework.security"))
			.withPropertyValues("management.endpoints.web.exposure.include=*")
			.run((context) -> assertThat(context).hasNotFailed()
				.doesNotHaveBean(SecurityFilterChainInspector.class)
				.doesNotHaveBean(SecurityProblemsLogger.class)
				.doesNotHaveBean(SecurityFilterChainsEndpoint.class));
	}

	/**
	 * {@link FilterChainProxy} cannot be loaded in a WebFlux application, because the servlet API is missing.
	 */
	@Test
	void inspectsWebFluxApplicationsWithoutServletApi() {
		new ReactiveWebApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
			.withClassLoader(new FilteredClassLoader(FilterChainProxy.class))
			.withPropertyValues("management.endpoints.web.exposure.include=*")
			.run((context) -> assertThat(context).hasSingleBean(ReactiveSecurityFilterChainInspector.class)
				.hasSingleBean(SecurityProblemsLogger.class)
				.hasSingleBean(SecurityFilterChainsEndpoint.class));
	}

	@Test
	void endpointIsNotCreatedUnlessExposed() {
		this.contextRunner.withUserConfiguration(TwoChainsConfiguration.class)
			.run((context) -> assertThat(context).doesNotHaveBean(SecurityFilterChainsEndpoint.class));
	}

	@Test
	void endpointReportsChainsWhenExposed() {
		this.contextRunner.withUserConfiguration(TwoChainsConfiguration.class)
			.withPropertyValues("management.endpoints.web.exposure.include=securityfilterchains")
			.run((context) -> assertThat(context.getBean(SecurityFilterChainsEndpoint.class).securityFilterChains()
				.chains()).extracting(SecurityFilterChainDescription::beanName)
				.containsExactly("apiChain", "defaultChain"));
	}

	@Test
	void webPageIsCreatedOnlyWhenExposed() {
		this.contextRunner.withUserConfiguration(TwoChainsConfiguration.class)
			.run((context) -> assertThat(context).doesNotHaveBean(SecurityInspectorUiEndpoint.class));
		this.contextRunner.withUserConfiguration(TwoChainsConfiguration.class)
			.withPropertyValues("management.endpoints.web.exposure.include=securityinspector")
			.run((context) -> assertThat(context.getBean(SecurityInspectorUiEndpoint.class).page())
				.contains("<title>Spring Security Inspector</title>"));
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class TwoChainsConfiguration {

		@Bean
		@Order(1)
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return http.securityMatcher(TestMatchers.pathPattern("/api/**"))
				.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
				.httpBasic(Customizer.withDefaults())
				.build();
		}

		@Bean
		@Order(2)
		SecurityFilterChain defaultChain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll()).build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class IgnoringConfiguration {

		@Bean
		WebSecurityCustomizer ignoreStatic() {
			return (web) -> web.ignoring().requestMatchers(TestMatchers.pathPattern("/static/**"));
		}

		@Bean
		SecurityFilterChain defaultChain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll()).build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity(debug = true)
	static class DebugConfiguration {

		@Bean
		SecurityFilterChain defaultChain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll()).build();
		}

	}

}
