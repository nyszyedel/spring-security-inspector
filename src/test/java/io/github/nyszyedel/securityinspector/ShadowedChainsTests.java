package io.github.nyszyedel.securityinspector;

import java.util.List;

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
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.OrRequestMatcher;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

@ExtendWith(OutputCaptureExtension.class)
class ShadowedChainsTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void specificChainAfterBroaderChainIsShadowed() {
		List<ShadowedSecurityFilterChain> shadowed = shadowedChains(WrongOrderConfiguration.class);

		assertThat(shadowed).singleElement().satisfies((chain) -> {
			assertThat(chain.chain().beanName()).isEqualTo("adminChain");
			assertThat(chain.pattern()).isEqualTo("/api/admin/**");
			assertThat(chain.shadowedBy().beanName()).isEqualTo("apiChain");
			assertThat(chain.message()).contains("'adminChain' never handles /api/admin/**")
				.contains("'apiChain' (order 0, PathPattern [/api/**])");
		});
	}

	@Test
	void specificChainBeforeBroaderChainIsNotShadowed() {
		assertThat(shadowedChains(RightOrderConfiguration.class)).isEmpty();
	}

	@Test
	void methodSpecificChainDoesNotShadowChainForAllMethods() {
		assertThat(shadowedChains(MethodSpecificConfiguration.class)).isEmpty();
	}

	@Test
	void onlyShadowedPatternOfChainIsReported() {
		assertThat(shadowedChains(PartlyShadowedConfiguration.class)).singleElement()
			.satisfies((chain) -> assertThat(chain.pattern()).isEqualTo("/api/admin/**"));
	}

	@Test
	void endpointReportsShadowedChains() {
		this.contextRunner.withUserConfiguration(WrongOrderConfiguration.class)
			.withPropertyValues("management.endpoints.web.exposure.include=securityfilterchains")
			.run((context) -> assertThat(
					context.getBean(SecurityFilterChainsEndpoint.class).securityFilterChains().shadowed())
				.hasSize(1));
	}

	@Test
	void logsWarningWhenApplicationIsReady(CapturedOutput output) {
		this.contextRunner.withUserConfiguration(WrongOrderConfiguration.class).run((context) -> {
			context.publishEvent(mock(ApplicationReadyEvent.class));

			assertThat(output).contains("SecurityFilterChain 'adminChain' never handles /api/admin/**");
		});
	}

	@Test
	void warningCanBeDisabled() {
		this.contextRunner.withUserConfiguration(WrongOrderConfiguration.class)
			.withPropertyValues("security-inspector.warn-shadowed-chains=false")
			.run((context) -> assertThat(context).doesNotHaveBean(ShadowedChainsLogger.class));
	}

	@Test
	void samplePathReplacesWildcards() {
		assertThat(RequestPatterns.samplePath("/api/**", "x/y")).isEqualTo("/api/x/y");
		assertThat(RequestPatterns.samplePath("/users/{id}/*.json", "x")).isEqualTo("/users/x/x.json");
		assertThat(RequestPatterns.samplePath("/files/{*path}", "x/y")).isEqualTo("/files/x/y");
	}

	private List<ShadowedSecurityFilterChain> shadowedChains(Class<?> configuration) {
		Object[] result = new Object[1];
		this.contextRunner.withUserConfiguration(configuration)
			.run((context) -> result[0] = context.getBean(SecurityFilterChainInspector.class).shadowedChains());
		@SuppressWarnings("unchecked")
		List<ShadowedSecurityFilterChain> shadowed = (List<ShadowedSecurityFilterChain>) result[0];
		return shadowed;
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

		@Bean
		@Order(3)
		SecurityFilterChain webChain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll()).build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class MethodSpecificConfiguration {

		@Bean
		@Order(1)
		SecurityFilterChain readChain(HttpSecurity http) throws Exception {
			return http.securityMatcher(pathPattern(HttpMethod.GET, "/api/**"))
				.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll())
				.build();
		}

		@Bean
		@Order(2)
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return chain(http, "/api/**");
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class PartlyShadowedConfiguration {

		@Bean
		@Order(1)
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return chain(http, "/api/**");
		}

		@Bean
		@Order(2)
		SecurityFilterChain adminChain(HttpSecurity http) throws Exception {
			return http.securityMatcher(new OrRequestMatcher(pathPattern("/api/admin/**"), pathPattern("/admin/**")))
				.authorizeHttpRequests((requests) -> requests.anyRequest().hasRole("ADMIN"))
				.build();
		}

	}

}
