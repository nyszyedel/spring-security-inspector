package io.github.nyszyedel.securityinspector;

import java.util.Map;

import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.MessageDigestPasswordEncoder;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

@SuppressWarnings("deprecation")
class WeakPasswordEncoderTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void findsPlainText() {
		this.contextRunner.withBean("encoder", PasswordEncoder.class, NoOpPasswordEncoder::getInstance).run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(inspector.weakPasswordEncoders())
				.containsExactly(new WeakPasswordEncoder("encoder", "NoOpPasswordEncoder", "stores them as plain text"));
			assertThatExceptionOfType(AssertionError.class).isThrownBy(() -> assertThat(inspector).hasNoProblems())
				.withMessageContaining("- WEAK_PASSWORDS: PasswordEncoder 'encoder' does not protect new passwords");
			assertThat(inspector).hasNoProblemsExcept(SecurityProblem.WEAK_PASSWORDS);
		});
	}

	@Test
	void findsFastHashesAndCheapBcrypt() {
		this.contextRunner
			.withBean("md5", PasswordEncoder.class, () -> new MessageDigestPasswordEncoder("MD5"))
			.withBean("cheap", PasswordEncoder.class, () -> new BCryptPasswordEncoder(4))
			.withBean("delegating", PasswordEncoder.class,
					() -> new DelegatingPasswordEncoder("noop", Map.of("noop", NoOpPasswordEncoder.getInstance())))
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).weakPasswordEncoders())
				.extracting(WeakPasswordEncoder::beanName)
				.containsExactlyInAnyOrder("md5", "cheap", "delegating"));
	}

	@Test
	void acceptsStrongEncodersThatStillCheckOldPasswords() {
		this.contextRunner.withBean("bcrypt", PasswordEncoder.class, BCryptPasswordEncoder::new)
			.withBean("delegating", PasswordEncoder.class, PasswordEncoderFactories::createDelegatingPasswordEncoder)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class)).hasNoProblems());
	}

	@Test
	void findsPlainTextInWebFluxApplications() {
		new ReactiveWebApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
			.withBean("encoder", PasswordEncoder.class, NoOpPasswordEncoder::getInstance)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).weakPasswordEncoders())
				.hasSize(1));
	}

}
