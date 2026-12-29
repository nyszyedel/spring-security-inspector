package io.github.nyszyedel.securityinspector;

import java.util.List;

/**
 * Explains why a method security annotation is not checked and how to enable it.
 */
final class IgnoredMethodSecurity {

	private IgnoredMethodSecurity() {
	}

	static List<String> messages(SecurityFilterChainInspector inspector) {
		boolean reactive = inspector instanceof ReactiveSecurityFilterChainInspector;
		return inspector.securedMethods()
			.stream()
			.flatMap((method) -> method.ignoredAnnotations()
				.stream()
				.map((annotation) -> annotation + " on " + method.beanName() + "." + method.method()
						+ " is not checked. " + ((method.obstacle() != null) ? advice(method.obstacle()) : advice(annotation, reactive))))
			.toList();
	}

	private static String advice(String obstacle) {
		return "Spring checks it in a proxy, and a proxy never sees calls of a " + obstacle
				+ " method. Move the annotation to a method that other beans call and that is not private, final or static.";
	}

	private static String advice(String annotation, boolean reactive) {
		boolean prePost = annotation.startsWith("@Pre") || annotation.startsWith("@Post");
		if (reactive) {
			return prePost ? "Add @EnableReactiveMethodSecurity to a configuration class."
					: "Reactive method security only checks @PreAuthorize, @PostAuthorize, @PreFilter and @PostFilter.";
		}
		if (annotation.startsWith("@Secured")) {
			return "Add @EnableMethodSecurity(securedEnabled = true) to a configuration class.";
		}
		if (!prePost) {
			return "Add @EnableMethodSecurity(jsr250Enabled = true) to a configuration class.";
		}
		return "Add @EnableMethodSecurity to a configuration class.";
	}

}
