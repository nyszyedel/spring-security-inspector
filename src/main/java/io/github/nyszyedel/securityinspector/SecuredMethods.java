package io.github.nyszyedel.securityinspector;

import java.lang.reflect.AnnotatedElement;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.beans.factory.ListableBeanFactory;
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

	private static final Set<String> ANNOTATIONS = Set.of("org.springframework.security.access.prepost.PreAuthorize",
			"org.springframework.security.access.prepost.PostAuthorize",
			"org.springframework.security.access.prepost.PreFilter",
			"org.springframework.security.access.prepost.PostFilter",
			"org.springframework.security.access.annotation.Secured", "jakarta.annotation.security.RolesAllowed",
			"jakarta.annotation.security.PermitAll", "jakarta.annotation.security.DenyAll");

	private SecuredMethods() {
	}

	static List<SecuredMethodDescription> of(ListableBeanFactory beanFactory) {
		List<SecuredMethodDescription> methods = new ArrayList<>();
		for (String beanName : beanFactory.getBeanDefinitionNames()) {
			Class<?> type = beanFactory.getType(beanName, false);
			if (type == null || type.getName().startsWith("org.springframework.")) {
				continue;
			}
			Class<?> userClass = ClassUtils.getUserClass(type);
			List<String> classAnnotations = annotations(userClass);
			for (Method method : ReflectionUtils.getUniqueDeclaredMethods(userClass, SecuredMethods::isCandidate)) {
				List<String> annotations = annotations(method);
				if (annotations.isEmpty() && Modifier.isPublic(method.getModifiers())) {
					annotations = classAnnotations;
				}
				if (!annotations.isEmpty()) {
					methods.add(new SecuredMethodDescription(beanName, userClass.getName(), signature(method),
							annotations));
				}
			}
		}
		methods.sort(Comparator.comparing(SecuredMethodDescription::beanName)
			.thenComparing(SecuredMethodDescription::method));
		return methods;
	}

	private static boolean isCandidate(Method method) {
		return method.getDeclaringClass() != Object.class && !method.isSynthetic() && !method.isBridge();
	}

	private static List<String> annotations(AnnotatedElement element) {
		Map<String, String> nearest = new LinkedHashMap<>();
		MergedAnnotations.from(element, SearchStrategy.TYPE_HIERARCHY)
			.stream()
			.filter((annotation) -> ANNOTATIONS.contains(annotation.getType().getName()))
			.forEach((annotation) -> nearest.putIfAbsent(annotation.getType().getName(), describe(annotation)));
		return List.copyOf(nearest.values());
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

	private static String signature(Method method) {
		return Arrays.stream(method.getParameterTypes())
			.map(Class::getSimpleName)
			.collect(Collectors.joining(", ", method.getName() + "(", ")"));
	}

}
