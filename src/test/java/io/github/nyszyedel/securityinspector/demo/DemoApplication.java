package io.github.nyszyedel.securityinspector.demo;

import java.util.List;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;

/**
 * Runs an application with a shadowed chain and a weak password encoder to try the web page
 * at {@code http://localhost:8080/actuator/securityinspector}.
 */
@SpringBootApplication
@EnableMethodSecurity
class DemoApplication {

	public static void main(String[] args) {
		SpringApplication application = new SpringApplication(DemoApplication.class);
		application.setDefaultProperties(java.util.Map.of("management.endpoints.web.exposure.include",
				"securityfilterchains,securityinspector"));
		application.run(args);
	}

	@Bean
	OrderService orderService() {
		return new OrderService();
	}

	@Bean
	@SuppressWarnings("deprecation")
	PasswordEncoder passwordEncoder() {
		return NoOpPasswordEncoder.getInstance();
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
				.requestMatchers(pathPattern(HttpMethod.GET, "/api/products")).permitAll()
				.anyRequest().authenticated())
			.httpBasic(Customizer.withDefaults())
			.build();
	}

	@Bean
	@Order(2)
	SecurityFilterChain adminChain(HttpSecurity http) throws Exception {
		return http.securityMatcher(pathPattern("/api/admin/**"))
			.authorizeHttpRequests((requests) -> requests.anyRequest().hasRole("ADMIN"))
			.httpBasic(Customizer.withDefaults())
			.build();
	}

	@Bean
	@Order(3)
	SecurityFilterChain defaultChain(HttpSecurity http) throws Exception {
		return http.authorizeHttpRequests((requests) -> requests
				.requestMatchers(pathPattern("/actuator/**")).permitAll()
				.anyRequest().authenticated())
			.formLogin(Customizer.withDefaults())
			.build();
	}

	@RestController
	static class ShopController {

		@GetMapping("/api/products")
		List<String> products() {
			return List.of("Surfboard", "Wetsuit");
		}

		@PostMapping("/api/orders")
		void order() {
		}

		@DeleteMapping("/api/admin/users/{id}")
		void deleteUser(@PathVariable long id) {
		}

	}

	static class OrderService {

		@PreAuthorize("hasRole('ADMIN')")
		public void cancel(Long id) {
		}

		@PreAuthorize("isAuthenticated()")
		public void place(String product, int quantity) {
		}

		@Secured("ROLE_SUPPORT")
		public void refund(Long id) {
		}

	}

}
