package io.github.nyszyedel.securityinspector;

import java.util.List;

import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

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

			assertThat(inspector.uncheckedAudiences()).extracting(UncheckedAudience::beanName)
				.containsExactly("jwtDecoderByIssuerUri");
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
	void findsOwnDecodersWithoutAnAudience() {
		NimbusJwtDecoder withDefaults = decoder(JwtValidators.createDefaultWithIssuer("https://login.example.com"));
		this.contextRunner.withBean("ownDecoder", JwtDecoder.class, () -> withDefaults)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).uncheckedAudiences())
				.singleElement()
				.satisfies((decoder) -> {
					assertThat(decoder.beanName()).isEqualTo("ownDecoder");
					assertThat(decoder.message()).contains("new JwtClaimValidator<>(\"aud\", ...) in setJwtValidator");
				}));
	}

	@Test
	void acceptsOwnDecodersThatCheckTheAudienceOrMayDoSo() {
		OAuth2TokenValidator<Jwt> audience = new JwtClaimValidator<List<String>>("aud", (aud) -> aud.contains("orders"));
		OAuth2TokenValidator<Jwt> own = (token) -> OAuth2TokenValidatorResult.success();
		for (OAuth2TokenValidator<Jwt> validator : List.of(audience, own)) {
			NimbusJwtDecoder decoder = decoder(
					new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefault(), validator));
			this.contextRunner.withBean(JwtDecoder.class, () -> decoder)
				.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).uncheckedAudiences())
					.isEmpty());
		}
	}

	private static NimbusJwtDecoder decoder(OAuth2TokenValidator<Jwt> validator) {
		NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri("https://login.example.com/keys").build();
		decoder.setJwtValidator(validator);
		return decoder;
	}

	@Test
	void leavesOutDecodersItDoesNotKnow() {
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
