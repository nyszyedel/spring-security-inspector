package io.github.nyszyedel.securityinspector.actuator;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;

@SpringBootApplication
class ActuatorApplication {

	@Bean
	SecurityFilterChain chain(HttpSecurity http, @Value("${test.protected:false}") boolean isProtected,
			@Value("${test.csrf:true}") boolean csrf) throws Exception {
		if (!csrf) {
			http.csrf((configurer) -> configurer.disable());
		}
		return http.authorizeHttpRequests((requests) -> {
			if (isProtected) {
				requests.requestMatchers(pathPattern("/actuator/**")).hasRole("ADMIN");
			}
			requests.anyRequest().permitAll();
		}).build();
	}

}
