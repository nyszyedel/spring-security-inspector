package io.github.nyszyedel.securityinspector;

import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;

import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

class UncheckedAudienceTests {

	private static final String JWT = "spring.security.oauth2.resourceserver.jwt.";

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withUserConfiguration(Application.class)
		.withPropertyValues(JWT + "issuer-uri=https://login.example.com");

	@Test
	void findsTheDecoderOfSpringBoot() {
		this.contextRunner.run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(inspector.uncheckedAudiences()).containsExactly(new UncheckedAudience("jwtDecoderByIssuerUri"));
			assertThat(SecurityProblem.UNCHECKED_AUDIENCE.find(inspector)).singleElement()
				.asString()
				.startsWith("JWT decoder 'jwtDecoderByIssuerUri' does not check for whom a token was issued")
				.contains(JWT + "audiences");
		});
	}

	@Test
	void acceptsAnAudience() {
		this.contextRunner.withPropertyValues(JWT + "audiences=orders")
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).uncheckedAudiences())
				.isEmpty());
		this.contextRunner.withPropertyValues(JWT + "audiences[0]=orders")
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).uncheckedAudiences())
				.isEmpty());
	}

	@Test
	void leavesOutApplicationsWithTheirOwnValidator() {
		this.contextRunner.withBean(OAuth2TokenValidator.class, JwtValidators::createDefault)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).uncheckedAudiences())
				.isEmpty());
	}

	@Test
	void leavesOutApplicationsWithTheirOwnDecoder() {
		this.contextRunner.withBean(JwtDecoder.class, () -> (token) -> null)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).uncheckedAudiences())
				.isEmpty());
	}

	@Test
	void findsTheDecoderInWebFluxApplications() {
		new ReactiveWebApplicationContextRunner().withUserConfiguration(Application.class)
			.withPropertyValues(JWT + "jwk-set-uri=https://login.example.com/keys")
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).uncheckedAudiences())
				.hasSize(1));
	}

	@Configuration(proxyBeanMethods = false)
	@EnableAutoConfiguration
	static class Application {

	}

}
