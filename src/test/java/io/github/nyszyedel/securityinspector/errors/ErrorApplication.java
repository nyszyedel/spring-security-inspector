package io.github.nyszyedel.securityinspector.errors;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.DispatcherType;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;

@SpringBootApplication
class ErrorApplication {

	@Bean
	SecurityFilterChain apiChain(HttpSecurity http, @Value("${open-error-page:false}") boolean openErrorPage)
			throws Exception {
		return http.authorizeHttpRequests((requests) -> {
			if (openErrorPage) {
				requests.dispatcherTypeMatchers(DispatcherType.ERROR).permitAll();
			}
			requests.requestMatchers(pathPattern("/public/**"), pathPattern("/actuator/**")).permitAll().anyRequest().authenticated();
		}).build();
	}

	@RestController
	static class PublicController {

		@GetMapping("/public/broken")
		String broken() {
			throw new IllegalStateException("broken");
		}

	}

}
