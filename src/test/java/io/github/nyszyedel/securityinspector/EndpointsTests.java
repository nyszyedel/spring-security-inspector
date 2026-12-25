package io.github.nyszyedel.securityinspector;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.tuple;

class EndpointsTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
		.withUserConfiguration(ShopConfiguration.class);

	@Test
	void listsTheRuleOfEveryEndpoint() {
		assertThat(endpoints())
			.extracting(EndpointDescription::method, EndpointDescription::pattern, EndpointDescription::chain,
					EndpointDescription::access, EndpointDescription::open)
			.containsExactly(tuple("GET", "/api/orders/{id}", "apiChain", "authenticated", false),
					tuple("GET", "/api/products", "apiChain", "permitAll", true),
					tuple("POST", "/api/products", "apiChain", "hasRole('ADMIN')", false),
					tuple("GET", "/assets/logo", null, "unsecured", true),
					tuple("ANY", "/home", "webChain", "permitAll", true),
					tuple("GET", "/reports", "webChain", "permitAll", false),
					tuple("GET", "/support", "webChain", "permitAll", true));
	}

	@Test
	void namesTheHandler() {
		assertThat(endpoint("/api/orders/{id}").handler()).endsWith("ShopController#order(String)");
	}

	@Test
	void checkedAnnotationsCloseAnEndpoint() {
		assertThat(endpoint("/reports").annotations()).containsExactly("@PreAuthorize(\"hasRole('ANALYST')\")");
	}

	@Test
	void ignoredAnnotationsDoNotCloseAnEndpoint() {
		assertThat(endpoint("/support").annotations()).isEmpty();
	}

	@Test
	void splitsHandlersThatDependOnTheMethod() {
		this.contextRunner.withUserConfiguration(SearchConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).endpoints())
				.filteredOn((endpoint) -> endpoint.pattern().equals("/api/search"))
				.extracting(EndpointDescription::method, EndpointDescription::open)
				.containsExactly(tuple("DELETE", false), tuple("GET", true), tuple("POST", false),
						tuple("PUT", false)));
	}

	@Test
	void includesThePathOfTheDispatcherServlet() {
		this.contextRunner.withPropertyValues("spring.mvc.servlet.path=/app")
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).endpoints())
				.filteredOn((endpoint) -> endpoint.handler().endsWith("#order(String)"))
				.extracting(EndpointDescription::pattern, EndpointDescription::chain)
				.containsExactly(tuple("/app/api/orders/{id}", "webChain")));
	}

	@Test
	void copesWithRegularExpressionsAndFailingRules() {
		new WebApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
			.withUserConfiguration(FailingRuleConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).endpoints())
				.extracting(EndpointDescription::pattern, EndpointDescription::access, EndpointDescription::open)
				.containsExactly(tuple("/codes/{code:[a-z]{3}}/{part}", "permitAll", true),
						tuple("/tenants", "unknown, the rule failed with IllegalStateException", false)));
	}

	@Test
	void assertsWhichEndpointsMayBeOpen() {
		this.contextRunner.run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(inspector).hasNoOpenEndpointsExcept("GET /api/products", "/assets/logo", "/home", "/support");
			assertThatExceptionOfType(AssertionError.class)
				.isThrownBy(() -> assertThat(inspector).hasNoOpenEndpointsExcept("POST /api/products", "/assets/logo",
						"/home", "/support"))
				.withMessageStartingWith(
						"Expected these endpoints to need authentication but anonymous users can call them:")
				.withMessageContaining("- GET /api/products (permitAll), handled by ")
				.withMessageNotContaining("/home");
		});
	}

	@Test
	void comparesTheEndpointsWithASnapshot(@TempDir Path directory) {
		Path file = directory.resolve("security/snapshot.txt");
		this.contextRunner.run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThatExceptionOfType(AssertionError.class)
				.isThrownBy(() -> assertThat(inspector).matchesSnapshot(file))
				.withMessageStartingWith("Created the snapshot");
			assertThat(inspector).matchesSnapshot(file);
			assertThat(Files.readString(file)).contains("\nPOST /api/products -> hasRole('ADMIN')\n",
					"\nGET /reports -> permitAll + @PreAuthorize(\"hasRole('ANALYST')\")\n",
					"\nANY /home -> permitAll [open]\n");

			Files.writeString(file, Files.readString(file)
				.replace("POST /api/products -> hasRole('ADMIN')", "POST /api/products -> hasRole('OWNER')")
				.replace("ANY /home -> permitAll [open]\n", "")
				.replace("\n", "\r\n"));
			assertThatExceptionOfType(AssertionError.class)
				.isThrownBy(() -> assertThat(inspector).matchesSnapshot(file))
				.withMessageContaining(String.join(System.lineSeparator(),
						"- POST /api/products -> hasRole('OWNER')", "+ POST /api/products -> hasRole('ADMIN')",
						"+ ANY /home -> permitAll [open]"));

			System.setProperty("security-inspector.update-snapshot", "true");
			try {
				assertThat(inspector).matchesSnapshot(file);
			}
			finally {
				System.clearProperty("security-inspector.update-snapshot");
			}
			assertThat(inspector).matchesSnapshot(file);
		});
	}

	@Test
	void listsNothingWithoutControllers() {
		new WebApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).endpoints()).isEmpty());
	}

	private EndpointDescription endpoint(String pattern) {
		return endpoints().stream().filter((endpoint) -> endpoint.pattern().equals(pattern)).findFirst().orElseThrow();
	}

	private List<EndpointDescription> endpoints() {
		List<EndpointDescription> endpoints = new ArrayList<>();
		this.contextRunner
			.run((context) -> endpoints.addAll(context.getBean(SecurityFilterChainInspector.class).endpoints()));
		return endpoints;
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebMvc
	@EnableWebSecurity
	@EnableMethodSecurity
	static class ShopConfiguration {

		@Bean
		ShopController shopController() {
			return new ShopController();
		}

		@Bean
		WebSecurityCustomizer ignoreAssets() {
			return (web) -> web.ignoring().requestMatchers(pathPattern("/assets/**"));
		}

		@Bean
		@Order(1)
		SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
			return http.securityMatcher(pathPattern("/api/**"))
				.authorizeHttpRequests((requests) -> requests
					.requestMatchers(pathPattern(HttpMethod.GET, "/api/products"),
							pathPattern(HttpMethod.GET, "/api/search"))
					.permitAll()
					.requestMatchers(pathPattern("/api/products"))
					.hasRole("ADMIN")
					.anyRequest()
					.authenticated())
				.build();
		}

		@Bean
		@Order(2)
		SecurityFilterChain webChain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll()).build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class SearchConfiguration {

		@Bean
		SearchController searchController() {
			return new SearchController();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebMvc
	@EnableWebSecurity
	static class FailingRuleConfiguration {

		@Bean
		TenantController tenantController() {
			return new TenantController();
		}

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return http
				.authorizeHttpRequests((requests) -> requests.requestMatchers(pathPattern("/tenants"))
					.access((authentication, request) -> {
						throw new IllegalStateException("no tenant");
					})
					.anyRequest()
					.permitAll())
				.build();
		}

	}

	@RestController
	static class TenantController {

		@GetMapping("/codes/{code:[a-z]{3}}/{part}")
		void code() {
		}

		@GetMapping("/tenants")
		void tenants() {
		}

	}

	@RestController
	static class SearchController {

		@RequestMapping("/api/search")
		void search() {
		}

	}

	@RestController
	static class ShopController {

		@GetMapping("/api/products")
		void products() {
		}

		@PostMapping("/api/products")
		void addProduct() {
		}

		@GetMapping("/api/orders/{id}")
		void order(String id) {
		}

		@GetMapping("/assets/logo")
		void logo() {
		}

		@RequestMapping("/home")
		void home() {
		}

		@GetMapping("/reports")
		@PreAuthorize("hasRole('ANALYST')")
		public void reports() {
		}

		@GetMapping("/support")
		@Secured("ROLE_SUPPORT")
		public void support() {
		}

	}

}
