package io.github.nyszyedel.securityinspector;

import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;
import org.springframework.util.ClassUtils;

/**
 * A JWT decoder that accepts tokens the authorization server issued for other applications.
 *
 * @param beanName name of the decoder bean
 * @param fix what makes the decoder check the audience
 */
public record UncheckedAudience(String beanName, String fix) {

	private static final String PROPERTY = "spring.security.oauth2.resourceserver.jwt.audiences";

	private static final String PROPERTY_FIX = "Set " + PROPERTY + " to the audience of this application.";

	private static final String VALIDATOR_FIX = "Combine JwtValidators.createDefault() with new JwtClaimValidator<>(\"aud\", "
			+ "...) in setJwtValidator, or let Spring Boot create the decoder and set " + PROPERTY + ".";

	private static final String VALIDATOR = "org.springframework.security.oauth2.core.OAuth2TokenValidator";

	/** Validators of Spring Security that check something else. */
	private static final Set<String> OTHER_VALIDATORS = Set.of("JwtTimestampValidator", "JwtIssuerValidator",
			"JwtIssuedAtValidator", "JwtTypeValidator", "X509CertificateThumbprintValidator");

	/**
	 * @param decoderType simple name of the decoder interface. Spring Boot can create decoders for Spring MVC and WebFlux
	 * in the same application, but only one of them is used.
	 */
	static List<UncheckedAudience> find(ListableBeanFactory beanFactory, String decoderType) {
		if (!(beanFactory instanceof ConfigurableListableBeanFactory configurable)) {
			return List.of();
		}
		return beanNames(beanFactory, "org.springframework.security.oauth2.jwt." + decoderType).stream()
			.map((name) -> isFromSpringBoot(configurable, name) ? checkProperty(configurable, name)
					: checkValidators(configurable, name))
			.filter(Objects::nonNull)
			.toList();
	}

	private static UncheckedAudience checkProperty(ConfigurableListableBeanFactory beanFactory, String beanName) {
		boolean checked = Binder.get(beanFactory.getBean(Environment.class))
			.bind(PROPERTY, Bindable.listOf(String.class))
			.map((audiences) -> !audiences.isEmpty())
			.orElse(false);
		// Spring Boot adds such beans to its decoder.
		return (checked || !beanNames(beanFactory, VALIDATOR).isEmpty()) ? null
				: new UncheckedAudience(beanName, PROPERTY_FIX);
	}

	private static UncheckedAudience checkValidators(ConfigurableListableBeanFactory beanFactory, String beanName) {
		Object decoder = beanFactory.getSingleton(beanName);
		Object validator = (decoder != null) ? PrivateFields.read(decoder, "jwtValidator") : null;
		return (validator == null || mayCheckAudience(validator)) ? null : new UncheckedAudience(beanName, VALIDATOR_FIX);
	}

	/**
	 * @return {@code true} also for a validator of the application, because nobody can tell what it checks
	 */
	private static boolean mayCheckAudience(Object validator) {
		if (PrivateFields.read(validator, "tokenValidators") instanceof Collection<?> validators) {
			return validators.stream().anyMatch(UncheckedAudience::mayCheckAudience);
		}
		if (!validator.getClass().getName().startsWith("org.springframework.security.")) {
			return true;
		}
		String name = validator.getClass().getSimpleName();
		if (name.equals("JwtClaimValidator")) {
			return "aud".equals(PrivateFields.read(validator, "claim"));
		}
		return !OTHER_VALIDATORS.contains(name);
	}

	/**
	 * The names are found without creating the beans, because a decoder may ask the authorization server for its keys.
	 */
	private static List<String> beanNames(ListableBeanFactory beanFactory, String className) {
		ClassLoader classLoader = UncheckedAudience.class.getClassLoader();
		if (!ClassUtils.isPresent(className, classLoader)) {
			return List.of();
		}
		return List
			.of(beanFactory.getBeanNamesForType(ClassUtils.resolveClassName(className, classLoader), true, false));
	}

	private static boolean isFromSpringBoot(ConfigurableListableBeanFactory beanFactory, String beanName) {
		String factory = beanFactory.containsBeanDefinition(beanName)
				? beanFactory.getBeanDefinition(beanName).getFactoryBeanName() : null;
		return factory != null && factory.startsWith("org.springframework.boot.");
	}

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		return ("JWT decoder '%s' does not check for whom a token was issued, so a token that a user gave to another "
				+ "application of the same authorization server is accepted here, too. %s")
			.formatted(this.beanName, this.fix);
	}

}
