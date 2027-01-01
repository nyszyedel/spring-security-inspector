package io.github.nyszyedel.securityinspector;

import java.util.List;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;
import org.springframework.util.ClassUtils;

/**
 * A JWT decoder of Spring Boot that accepts tokens the authorization server issued for other applications.
 *
 * @param beanName name of the decoder bean
 */
public record UncheckedAudience(String beanName) {

	private static final String PROPERTY = "spring.security.oauth2.resourceserver.jwt.audiences";

	private static final String VALIDATOR = "org.springframework.security.oauth2.core.OAuth2TokenValidator";

	/**
	 * @param decoderType simple name of the decoder interface. Spring Boot can create decoders for Spring MVC and WebFlux
	 * in the same application, but only one of them is used.
	 */
	static List<UncheckedAudience> find(ListableBeanFactory beanFactory, String decoderType) {
		if (!beanNames(beanFactory, VALIDATOR).isEmpty() || checksAudience(beanFactory.getBean(Environment.class))) {
			return List.of();
		}
		return beanNames(beanFactory, "org.springframework.security.oauth2.jwt." + decoderType).stream()
			.filter((name) -> isFromSpringBoot(beanFactory, name))
			.map(UncheckedAudience::new)
			.toList();
	}

	private static boolean checksAudience(Environment environment) {
		return Binder.get(environment)
			.bind(PROPERTY, Bindable.listOf(String.class))
			.map((audiences) -> !audiences.isEmpty())
			.orElse(false);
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

	/**
	 * Only these decoders are known to check nothing but the property. An own decoder may check the audience itself.
	 */
	private static boolean isFromSpringBoot(ListableBeanFactory beanFactory, String beanName) {
		if (!(beanFactory instanceof ConfigurableListableBeanFactory configurable)
				|| !configurable.containsBeanDefinition(beanName)) {
			return false;
		}
		String factory = configurable.getBeanDefinition(beanName).getFactoryBeanName();
		return factory != null && factory.startsWith("org.springframework.boot.");
	}

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		return ("JWT decoder '%s' does not check for whom a token was issued, so a token that a user gave to another "
				+ "application of the same authorization server is accepted here, too. Set %s to the audience of this "
				+ "application.")
			.formatted(this.beanName, PROPERTY);
	}

}
