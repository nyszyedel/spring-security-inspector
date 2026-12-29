package io.github.nyszyedel.securityinspector;

import java.lang.reflect.AnnotatedElement;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.aop.framework.autoproxy.AutoProxyUtils;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.core.annotation.MergedAnnotation;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.annotation.MergedAnnotations.SearchStrategy;
import org.springframework.util.ClassUtils;
import org.springframework.util.ReflectionUtils;

/**
 * Finds bean methods with method security annotations. Annotation types are matched by name, so neither Spring
 * Security's method security nor {@code jakarta.annotation-api} has to be on the classpath.
 */
final class SecuredMethods {

	private static final String CONFIGURATION_PACKAGE = "org.springframework.security.config.annotation.method.configuration.";

	private static final String PRE_POST = CONFIGURATION_PACKAGE + "PrePostMethodSecurityConfiguration";

	private static final String SECURED = CONFIGURATION_PACKAGE + "SecuredMethodSecurityConfiguration";

	private static final String JSR_250 = CONFIGURATION_PACKAGE + "Jsr250MethodSecurityConfiguration";

	private static final String GLOBAL = CONFIGURATION_PACKAGE + "GlobalMethodSecurityConfiguration";

	private static final Set<String> REACTIVE = Set.of(
			CONFIGURATION_PACKAGE + "ReactiveAuthorizationManagerMethodSecurityConfiguration",
			CONFIGURATION_PACKAGE + "ReactiveMethodSecurityConfiguration");

	private static final Map<String, String> CONFIGURATION_BY_ANNOTATION = Map.of(
			"org.springframework.security.access.prepost.PreAuthorize", PRE_POST,
			"org.springframework.security.access.prepost.PostAuthorize", PRE_POST,
			"org.springframework.security.access.prepost.PreFilter", PRE_POST,
			"org.springframework.security.access.prepost.PostFilter", PRE_POST,
			"org.springframework.security.access.annotation.Secured", SECURED,
			"jakarta.annotation.security.RolesAllowed", JSR_250, "jakarta.annotation.security.PermitAll", JSR_250,
			"jakarta.annotation.security.DenyAll", JSR_250);

	/** Aspects woven into the classes check every method, so no modifier is in their way. */
	private static final String ASPECTS = "org.springframework.security.authorization.method.aspectj.";

	private SecuredMethods() {
	}

	static List<SecuredMethodDescription> of(ListableBeanFactory beanFactory) {
		Map<String, Class<?>> types = new LinkedHashMap<>();
		Set<String> interfaceProxies = new HashSet<>();
		for (String beanName : beanFactory.getBeanDefinitionNames()) {
			Class<?> type = beanFactory.getType(beanName, false);
			if (type != null) {
				types.put(beanName, userClass(beanFactory, beanName, type));
				if (Proxy.isProxyClass(type)) {
					interfaceProxies.add(beanName);
				}
			}
		}
		Set<String> enabled = enabledConfigurations(types.values());
		boolean aspects = types.values().stream().anyMatch((type) -> type.getName().startsWith(ASPECTS));
		List<SecuredMethodDescription> methods = new ArrayList<>();
		for (Map.Entry<String, Class<?>> bean : types.entrySet()) {
			String beanName = bean.getKey();
			Class<?> userClass = bean.getValue();
			if (userClass.getName().startsWith("org.springframework.")) {
				continue;
			}
			Map<String, String> classAnnotations = annotations(userClass);
			for (Method method : ReflectionUtils.getUniqueDeclaredMethods(userClass, SecuredMethods::isCandidate)) {
				Map<String, String> annotations = annotations(method);
				if (annotations.isEmpty() && Modifier.isPublic(method.getModifiers())
						&& !Modifier.isStatic(method.getModifiers())) {
					annotations = classAnnotations;
				}
				if (!annotations.isEmpty()) {
					String obstacle = (aspects || interfaceProxies.contains(beanName)) ? null : obstacle(method);
					List<String> ignored = annotations.entrySet()
						.stream()
						.filter((entry) -> obstacle != null || !enabled.contains(CONFIGURATION_BY_ANNOTATION.get(entry.getKey())))
						.map(Map.Entry::getValue)
						.toList();
					methods.add(new SecuredMethodDescription(beanName, userClass.getName(), signature(method),
							List.copyOf(annotations.values()), ignored, obstacle));
				}
			}
		}
		methods.sort(Comparator.comparing(SecuredMethodDescription::beanName)
			.thenComparing(SecuredMethodDescription::method));
		return methods;
	}

	/**
	 * A proxy that only implements the interfaces of a bean does not tell which class it stands for.
	 */
	private static Class<?> userClass(ListableBeanFactory beanFactory, String beanName, Class<?> type) {
		if (Proxy.isProxyClass(type) && beanFactory instanceof ConfigurableListableBeanFactory configurable
				&& configurable.getMergedBeanDefinition(beanName)
					.getAttribute(AutoProxyUtils.ORIGINAL_TARGET_CLASS_ATTRIBUTE) instanceof Class<?> target) {
			return target;
		}
		return ClassUtils.getUserClass(type);
	}

	/**
	 * The proxy of a bean is a subclass, so it only sees calls of methods that a subclass can override.
	 */
	private static String obstacle(Method method) {
		int modifiers = method.getModifiers();
		if (Modifier.isPrivate(modifiers)) {
			return "private";
		}
		if (Modifier.isStatic(modifiers)) {
			return "static";
		}
		return Modifier.isFinal(modifiers) ? "final" : null;
	}

	private static Set<String> enabledConfigurations(Collection<Class<?>> types) {
		Set<String> names = types.stream().map(Class::getName).collect(Collectors.toSet());
		if (names.contains(GLOBAL)) {
			return Set.copyOf(CONFIGURATION_BY_ANNOTATION.values());
		}
		if (names.stream().anyMatch(REACTIVE::contains)) {
			names.add(PRE_POST);
		}
		return names;
	}

	private static boolean isCandidate(Method method) {
		return method.getDeclaringClass() != Object.class && !method.isSynthetic() && !method.isBridge();
	}

	private static Map<String, String> annotations(AnnotatedElement element) {
		Map<String, String> nearest = new LinkedHashMap<>();
		MergedAnnotations.from(element, SearchStrategy.TYPE_HIERARCHY)
			.stream()
			.filter((annotation) -> CONFIGURATION_BY_ANNOTATION.containsKey(annotation.getType().getName()))
			.forEach((annotation) -> nearest.putIfAbsent(annotation.getType().getName(), describe(annotation)));
		return nearest;
	}

	private static String describe(MergedAnnotation<?> annotation) {
		String name = "@" + annotation.getType().getSimpleName();
		Object value = annotation.getValue("value").orElse(null);
		if (value instanceof String expression) {
			return name + "(\"" + expression + "\")";
		}
		if (value instanceof String[] values) {
			return name + Arrays.stream(values).map((item) -> "\"" + item + "\"")
				.collect(Collectors.joining(", ", "({", "})"));
		}
		return name;
	}

	static String signature(Method method) {
		return Arrays.stream(method.getParameterTypes())
			.map(Class::getSimpleName)
			.collect(Collectors.joining(", ", method.getName() + "(", ")"));
	}

}
