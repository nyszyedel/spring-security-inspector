package io.github.nyszyedel.securityinspector.reactive;

import java.util.List;

import io.github.nyszyedel.securityinspector.AuthorizationRuleDescription;
import io.github.nyszyedel.securityinspector.CorsSimulation;
import io.github.nyszyedel.securityinspector.MissingCsrfProtection;
import io.github.nyszyedel.securityinspector.ReactiveSecurityFilterChainInspector;
import io.github.nyszyedel.securityinspector.SecurityFilterChainDescription;
import io.github.nyszyedel.securityinspector.SecurityFilterChainInspector;
import io.github.nyszyedel.securityinspector.SecurityFilterChainsEndpoint;
import io.github.nyszyedel.securityinspector.SecurityInspectorAutoConfiguration;
import io.github.nyszyedel.securityinspector.SecurityRequestSimulation;
import io.github.nyszyedel.securityinspector.ShadowedSecurityFilterChain;
import io.github.nyszyedel.securityinspector.UnhandledEndpoint;
import io.github.nyszyedel.securityinspector.UnsafeCors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.userdetails.MapReactiveUserDetailsService;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.authorization.AuthorizationWebFilter;
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatchers;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.reactive.config.EnableWebFlux;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.Mockito.mock;

@ExtendWith(OutputCaptureExtension.class)
class ReactiveSecurityFilterChainInspectorTests {

	private final ReactiveWebApplicationContextRunner contextRunner = new ReactiveWebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void registersReactiveInspector() {
		this.contextRunner.withUserConfiguration(ApiAndDefaultConfiguration.class)
			.run((context) -> assertThat(context).getBean(SecurityFilterChainInspector.class)
				.isInstanceOf(ReactiveSecurityFilterChainInspector.class));
	}

	@Test
	void findsRulesThatNeverApply() {
		this.contextRunner.withUserConfiguration(ShadowedRuleConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).shadowedRules())
				.singleElement()
				.satisfies((rule) -> assertThat(rule.message())
					.startsWith("hasRole('ADMIN') for /api/admin/** in SecurityFilterChain 'chain' never applies: "
							+ "authenticated for PathPattern [/api/**] comes first")));
	}

	@Test
	void findsSessionsWithoutCsrfProtection() {
		this.contextRunner.withUserConfiguration(LoginWithoutCsrfConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).missingCsrfProtection())
				.containsExactly(new MissingCsrfProtection("webChain", 1, "any request")));
	}

	@Test
	void findsSessionsSharedWithEveryWebsite() {
		this.contextRunner.withUserConfiguration(EveryOriginConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).unsafeCors())
				.containsExactly(new UnsafeCors("chain", 0, "GET /account")));
	}

	@Test
	void findsEndpointsWithoutChain() {
		this.contextRunner.withUserConfiguration(ApiOnlyConfiguration.class, AccountEndpointConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).unhandledEndpoints())
				.extracting(UnhandledEndpoint::endpoint)
				.containsExactly("GET /account"));
	}

	@Test
	void describesChainsInProxyOrder() {
		this.contextRunner.withUserConfiguration(ApiAndDefaultConfiguration.class).run((context) -> {
			List<SecurityFilterChainDescription> chains = context.getBean(SecurityFilterChainInspector.class)
				.describe();

			assertThat(chains).extracting(SecurityFilterChainDescription::order, SecurityFilterChainDescription::beanName,
					SecurityFilterChainDescription::requestMatcher)
				.containsExactly(tuple(0, "apiChain", "PathPattern [/api/**]"),
						tuple(1, "defaultChain", "any request"));
			assertThat(chains.get(0).filters()).contains(AuthorizationWebFilter.class.getName());
		});
	}

	@Test
	void describesAuthorizationRules() {
		this.contextRunner.withUserConfiguration(ApiAndDefaultConfiguration.class).run((context) -> {
			List<AuthorizationRuleDescription> rules = context.getBean(SecurityFilterChainInspector.class)
				.describe()
				.get(0)
				.authorizationRules();

			assertThat(rules).extracting(AuthorizationRuleDescription::requestMatcher, AuthorizationRuleDescription::access)
				.containsExactly(tuple("PathPattern [GET /api/products]", "permitAll"),
						tuple("PathPattern [/api/admin/**]", "hasRole('ADMIN')"),
						tuple("PathPattern [/api/ops/**]", "hasAnyAuthority('ROLE_OPS', 'SCOPE_ops')"),
						tuple("PathPattern [/api/never/**]", "denyAll"), tuple("any request", "authenticated"));
		});
	}

	@Test
	void simulatesRequests() {
		this.contextRunner.withUserConfiguration(ApiAndDefaultConfiguration.class).run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(inspector.simulate("GET", "/api/products", List.of()).granted()).isTrue();
			assertThat(inspector.simulate("POST", "/api/products", List.of()).granted()).isFalse();
			assertThat(inspector.simulate("DELETE", "/api/admin/users", List.of("ROLE_USER")).granted()).isFalse();
			assertThat(inspector.simulate("DELETE", "/api/admin/users", List.of("ROLE_ADMIN")).granted()).isTrue();
			assertThat(inspector.simulate("GET", "/api/ops/status", List.of("SCOPE_ops")).granted()).isTrue();
			assertThat(inspector.simulate("GET", "/api/never/x", List.of("ROLE_ADMIN")).granted()).isFalse();
			SecurityRequestSimulation home = inspector.simulate("GET", "/", List.of());
			assertThat(home.chain().beanName()).isEqualTo("defaultChain");
			assertThat(home.granted()).isTrue();
			assertThat(home.rule()).isEqualTo(new AuthorizationRuleDescription("any request", "permitAll"));
			assertThat(inspector.simulate("GET", "/api/ops/status", List.of()).rule().requestMatcher())
				.isEqualTo("PathPattern [/api/ops/**]");
		});
	}

	@Test
	void simulatedRequestWithoutMatchingChainHasNoChain() {
		this.contextRunner.withUserConfiguration(ApiOnlyConfiguration.class).run((context) -> {
			SecurityRequestSimulation simulation = context.getBean(SecurityFilterChainInspector.class)
				.simulate("GET", "/home", List.of());

			assertThat(simulation.chain()).isNull();
			assertThat(simulation.granted()).isNull();
		});
	}

	@Test
	void findsShadowedChains() {
		this.contextRunner.withUserConfiguration(WrongOrderConfiguration.class).run((context) -> {
			List<ShadowedSecurityFilterChain> shadowed = context.getBean(SecurityFilterChainInspector.class)
				.shadowedChains();

			assertThat(shadowed).singleElement().satisfies((chain) -> {
				assertThat(chain.chain().beanName()).isEqualTo("adminChain");
				assertThat(chain.pattern()).isEqualTo("/api/admin/**");
				assertThat(chain.shadowedBy().beanName()).isEqualTo("apiChain");
			});
		});
	}

	@Test
	void reportsNoShadowedChainsInRightOrder() {
		this.contextRunner.withUserConfiguration(ApiAndDefaultConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).shadowedChains())
				.isEmpty());
	}

	@Test
	void logsShadowedChainsWhenReady(CapturedOutput output) {
		this.contextRunner.withUserConfiguration(WrongOrderConfiguration.class)
			.run((context) -> context.publishEvent(mock(ApplicationReadyEvent.class)));

		assertThat(output).contains("SecurityFilterChain 'adminChain' never handles /api/admin/**");
	}

	@Test
	void endpointReportsReactiveChains() {
		this.contextRunner.withUserConfiguration(ApiAndDefaultConfiguration.class)
			.withPropertyValues("management.endpoints.web.exposure.include=securityfilterchains")
			.run((context) -> {
				SecurityFilterChainsEndpoint endpoint = context.getBean(SecurityFilterChainsEndpoint.class);

				assertThat(endpoint.securityFilterChains().chains()).hasSize(2);
				assertThat(endpoint.simulate(new String[] { "api", "admin", "users" }, "delete", "ADMIN", null, null, null)
					.granted()).isTrue();
			});
	}

	@Test
	void tellsWhetherACsrfTokenIsRequired() {
		this.contextRunner.withUserConfiguration(ApiOnlyConfiguration.class).run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(inspector.simulate("POST", "/api/orders", List.of()).csrfTokenRequired()).isTrue();
			assertThat(inspector.simulate("GET", "/api/orders", List.of()).csrfTokenRequired()).isFalse();
		});
	}

	@Test
	void simulatesCors() {
		this.contextRunner.withUserConfiguration(CorsConfigured.class).run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(cors(inspector, "https://shop.example.com", "DELETE").allowed()).isTrue();
			assertThat(cors(inspector, "https://evil.example.com", "DELETE").allowed()).isFalse();
		});
		this.contextRunner.withUserConfiguration(ApiOnlyConfiguration.class).run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(cors(inspector, "https://shop.example.com", "DELETE").explanation())
				.startsWith("SecurityFilterChain 'apiChain' has no CORS support");
			assertThat(cors(inspector, "https://shop.example.com", "GET").allowed()).isNull();
		});
	}

	private static CorsSimulation cors(SecurityFilterChainInspector inspector, String origin, String method) {
		return inspector.simulateCors(origin, method, "/api/orders", List.of());
	}

	@Configuration(proxyBeanMethods = false)
	static class CorsConfigured extends UsersConfiguration {

		@Bean
		SecurityWebFilterChain chain(ServerHttpSecurity http) {
			CorsConfiguration configuration = new CorsConfiguration();
			configuration.setAllowedOrigins(List.of("https://shop.example.com"));
			configuration.setAllowedMethods(List.of("DELETE"));
			return http.cors((cors) -> cors.configurationSource((exchange) -> configuration))
				.authorizeExchange((exchanges) -> exchanges.anyExchange().authenticated())
				.build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebFluxSecurity
	static class UsersConfiguration {

		@Bean
		MapReactiveUserDetailsService users() {
			return new MapReactiveUserDetailsService(
					User.withUsername("user").password("{noop}password").roles("USER").build());
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class ApiAndDefaultConfiguration extends UsersConfiguration {

		@Bean
		@Order(1)
		SecurityWebFilterChain apiChain(ServerHttpSecurity http) {
			return http.securityMatcher(ServerWebExchangeMatchers.pathMatchers("/api/**"))
				.authorizeExchange((exchanges) -> exchanges.pathMatchers(HttpMethod.GET, "/api/products")
					.permitAll()
					.pathMatchers("/api/admin/**")
					.hasRole("ADMIN")
					.pathMatchers("/api/ops/**")
					.hasAnyAuthority("SCOPE_ops", "ROLE_OPS")
					.pathMatchers("/api/never/**")
					.denyAll()
					.anyExchange()
					.authenticated())
				.httpBasic(Customizer.withDefaults())
				.build();
		}

		@Bean
		@Order(2)
		SecurityWebFilterChain defaultChain(ServerHttpSecurity http) {
			return http.authorizeExchange((exchanges) -> exchanges.anyExchange().permitAll()).build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class ApiOnlyConfiguration extends UsersConfiguration {

		@Bean
		SecurityWebFilterChain apiChain(ServerHttpSecurity http) {
			return http.securityMatcher(ServerWebExchangeMatchers.pathMatchers("/api/**"))
				.authorizeExchange((exchanges) -> exchanges.anyExchange().authenticated())
				.build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class WrongOrderConfiguration extends UsersConfiguration {

		@Bean
		@Order(1)
		SecurityWebFilterChain apiChain(ServerHttpSecurity http) {
			return http.securityMatcher(ServerWebExchangeMatchers.pathMatchers("/api/**"))
				.authorizeExchange((exchanges) -> exchanges.anyExchange().authenticated())
				.build();
		}

		@Bean
		@Order(2)
		SecurityWebFilterChain adminChain(ServerHttpSecurity http) {
			return http.securityMatcher(ServerWebExchangeMatchers.pathMatchers("/api/admin/**"))
				.authorizeExchange((exchanges) -> exchanges.anyExchange().hasRole("ADMIN"))
				.build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebFluxSecurity
	static class ShadowedRuleConfiguration {

		@Bean
		SecurityWebFilterChain chain(ServerHttpSecurity http) {
			return http
				.authorizeExchange((exchanges) -> exchanges.pathMatchers("/api/**")
					.authenticated()
					.pathMatchers("/api/admin/**")
					.hasRole("ADMIN")
					.anyExchange()
					.denyAll())
				.build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebFluxSecurity
	static class LoginWithoutCsrfConfiguration {

		@Bean
		@Order(1)
		SecurityWebFilterChain tokenChain(ServerHttpSecurity http) {
			return http.securityMatcher(ServerWebExchangeMatchers.pathMatchers("/token/**"))
				.authorizeExchange((exchanges) -> exchanges.anyExchange().authenticated())
				.securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
				.csrf(ServerHttpSecurity.CsrfSpec::disable)
				.build();
		}

		@Bean
		@Order(2)
		SecurityWebFilterChain webChain(ServerHttpSecurity http) {
			return http.authorizeExchange((exchanges) -> exchanges.anyExchange().authenticated())
				.formLogin(Customizer.withDefaults())
				.csrf(ServerHttpSecurity.CsrfSpec::disable)
				.build();
		}

		@Bean
		MapReactiveUserDetailsService users() {
			return new MapReactiveUserDetailsService(User.withUsername("user").password("{noop}test").build());
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebFluxSecurity
	@EnableWebFlux
	static class EveryOriginConfiguration {

		@Bean
		SecurityWebFilterChain chain(ServerHttpSecurity http) {
			CorsConfiguration configuration = new CorsConfiguration();
			configuration.setAllowedOriginPatterns(List.of("*"));
			configuration.setAllowCredentials(true);
			return http.authorizeExchange((exchanges) -> exchanges.anyExchange().authenticated())
				.formLogin(Customizer.withDefaults())
				.cors((cors) -> cors.configurationSource((exchange) -> configuration))
				.build();
		}

		@Bean
		MapReactiveUserDetailsService users() {
			return new MapReactiveUserDetailsService(User.withUsername("user").password("{noop}test").build());
		}

		@Bean
		AccountController controller() {
			return new AccountController();
		}

	}

	@EnableWebFlux
	@Configuration(proxyBeanMethods = false)
	static class AccountEndpointConfiguration {

		@Bean
		AccountController accountController() {
			return new AccountController();
		}

	}

	@RestController
	static class AccountController {

		@GetMapping("/account")
		String account() {
			return "account";
		}

	}

}
