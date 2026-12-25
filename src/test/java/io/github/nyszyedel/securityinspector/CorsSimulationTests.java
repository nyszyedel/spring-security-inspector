package io.github.nyszyedel.securityinspector;

import java.util.List;

import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.filter.CorsFilter;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CorsSimulationTests {

	private static final String SHOP = "https://shop.example.com";

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void checksOriginMethodAndHeaders() {
		this.contextRunner.withUserConfiguration(ConfigurationSource.class).run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(cors(inspector, SHOP, "DELETE", "/api/orders", "Authorization"))
				.isEqualTo(new CorsSimulation(SHOP, List.of("Authorization"), true, "Allowed, also with cookies."));
			assertThat(cors(inspector, "https://evil.example.com", "DELETE", "/api/orders").explanation())
				.isEqualTo("The origin is not allowed, only [https://shop.example.com].");
			assertThat(cors(inspector, SHOP, "PUT", "/api/orders").explanation())
				.isEqualTo("The method PUT is not allowed, only [GET, DELETE].");
			assertThat(cors(inspector, SHOP, "GET", "/api/orders", "authorization", "X-Tenant").explanation())
				.isEqualTo("The headers [X-Tenant] are not allowed, only [Authorization].");
			assertThat(cors(inspector, SHOP, "DELETE", "/other").explanation())
				.isEqualTo("No CORS configuration applies to /other.");
		});
	}

	@Test
	void explainsWildcardWithCredentials() {
		this.contextRunner.withUserConfiguration(WildcardWithCredentials.class)
			.run((context) -> assertThat(
					cors(context.getBean(SecurityFilterChainInspector.class), SHOP, "GET", "/api/orders").explanation())
				.startsWith("The allowed origin * cannot be combined with allowCredentials"));
	}

	@Test
	void findsMissingCorsSupportOfTheChain() {
		this.contextRunner.withUserConfiguration(Mvc.class, WithoutCors.class).run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			CorsSimulation cors = cors(inspector, SHOP, "DELETE", "/orders");
			assertThat(cors.allowed()).isFalse();
			assertThat(cors.explanation()).startsWith("SecurityFilterChain 'chain' has no CORS support and rejects");
			// No preflight, so the request reaches the controller with @CrossOrigin.
			assertThat(cors(inspector, SHOP, "GET", "/orders").allowed()).isTrue();
		});
	}

	@Test
	void readsCrossOriginOfControllers() {
		this.contextRunner.withUserConfiguration(Mvc.class, WithCors.class).run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(cors(inspector, SHOP, "DELETE", "/orders").explanation())
				.isEqualTo("Allowed, but not with cookies, because allowCredentials is not set.");
			assertThat(cors(inspector, "https://evil.example.com", "DELETE", "/orders").allowed()).isFalse();
			assertThat(cors(inspector, SHOP, "GET", "/internal", "Authorization").explanation())
				.isEqualTo("No CORS configuration applies to /internal.");
		});
	}

	@Test
	void doesNotJudgeFiltersOutsideOfSpringSecurity() {
		this.contextRunner.withUserConfiguration(WithoutCors.class, OwnFilter.class)
			.run((context) -> assertThat(
					cors(context.getBean(SecurityFilterChainInspector.class), SHOP, "DELETE", "/orders").allowed())
				.isNull());
	}

	@Test
	void endpointChecksCorsOnlyForAnOrigin() {
		this.contextRunner.withUserConfiguration(ConfigurationSource.class)
			.withPropertyValues("management.endpoints.web.exposure.include=securityfilterchains")
			.run((context) -> {
				SecurityFilterChainsEndpoint endpoint = context.getBean(SecurityFilterChainsEndpoint.class);
				String[] path = { "api", "orders" };

				assertThat(endpoint.simulate(path, "delete", null, null, null, null).cors()).isNull();
				assertThat(endpoint.simulate(path, "delete", null, null, SHOP, "Authorization, X-Tenant").cors().headers())
					.containsExactly("Authorization", "X-Tenant");
			});
	}

	@Test
	void assertions() {
		this.contextRunner.withUserConfiguration(ConfigurationSource.class).run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(inspector).request("DELETE", "/api/orders")
				.allowsOrigin(SHOP, "Authorization")
				.blocksOrigin("https://evil.example.com");
			assertThatThrownBy(() -> assertThat(inspector).request("PUT", "/api/orders").allowsOrigin(SHOP))
				.isInstanceOf(AssertionError.class)
				.hasMessage("Expected PUT /api/orders from https://shop.example.com to be allowed by CORS but it is "
						+ "blocked: The method PUT is not allowed, only [GET, DELETE].");
		});
	}

	private static CorsSimulation cors(SecurityFilterChainInspector inspector, String origin, String method,
			String path, String... headers) {
		return inspector.simulateCors(origin, method, path, List.of(headers));
	}

	private static UrlBasedCorsConfigurationSource source(CorsConfiguration configuration) {
		UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
		source.registerCorsConfiguration("/api/**", configuration);
		return source;
	}

	private static SecurityFilterChain authenticated(HttpSecurity http) throws Exception {
		return http.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated()).build();
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class ConfigurationSource {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			CorsConfiguration configuration = new CorsConfiguration();
			configuration.setAllowedOrigins(List.of(SHOP));
			configuration.setAllowedMethods(List.of("GET", "DELETE"));
			configuration.setAllowedHeaders(List.of("Authorization"));
			configuration.setAllowCredentials(true);
			return authenticated(http.cors((cors) -> cors.configurationSource(source(configuration))));
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class WildcardWithCredentials {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			CorsConfiguration configuration = new CorsConfiguration();
			configuration.setAllowedOrigins(List.of("*"));
			configuration.setAllowCredentials(true);
			return authenticated(http.cors((cors) -> cors.configurationSource(source(configuration))));
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class WithoutCors {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return authenticated(http);
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class WithCors {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return authenticated(http.cors(Customizer.withDefaults()));
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class OwnFilter {

		@Bean
		FilterRegistrationBean<CorsFilter> cors() {
			return new FilterRegistrationBean<>(new CorsFilter(source(new CorsConfiguration())));
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebMvc
	static class Mvc {

		@Bean
		OrderController orderController() {
			return new OrderController();
		}

	}

	@RestController
	static class OrderController {

		@CrossOrigin(SHOP)
		@DeleteMapping("/orders")
		void delete() {
		}

		@CrossOrigin(SHOP)
		@GetMapping("/orders")
		String orders() {
			return "";
		}

		@GetMapping("/internal")
		String internal() {
			return "";
		}

	}

}
