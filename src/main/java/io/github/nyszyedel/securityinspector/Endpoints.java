package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.springframework.util.ClassUtils;
import org.springframework.web.method.HandlerMethod;

/**
 * Finds out what a request to each controller method has to pass, by simulating an anonymous request to a sample
 * path.
 */
final class Endpoints {

	private static final String ANY = "ANY";

	private static final Set<String> RESTRICTING = Set.of("@PreAuthorize", "@PostAuthorize", "@Secured",
			"@RolesAllowed", "@DenyAll");

	private Endpoints() {
	}

	static List<EndpointDescription> describe(Collection<HandlerMapping> mappings,
			SecurityFilterChainInspector inspector) {
		Map<String, List<String>> annotations = checkedAnnotations(inspector.securedMethods());
		Set<EndpointDescription> endpoints = new LinkedHashSet<>();
		for (HandlerMapping mapping : mappings) {
			if (isErrorController(mapping.handler())) {
				continue;
			}
			List<String> checked = annotations.getOrDefault(key(mapping.handler()), List.of());
			for (String pattern : mapping.patterns()) {
				endpoints.addAll(describe(mapping, pattern, checked, inspector));
			}
		}
		return endpoints.stream()
			.sorted(Comparator.comparing(EndpointDescription::pattern).thenComparing(EndpointDescription::method))
			.toList();
	}

	private static List<EndpointDescription> describe(HandlerMapping mapping, String pattern, List<String> annotations,
			SecurityFilterChainInspector inspector) {
		String path = RequestPatterns.samplePath(pattern, "x");
		boolean anyMethod = mapping.methods().isEmpty();
		Collection<String> methods = anyMethod ? RequestPatterns.ALL_METHODS : mapping.methods();
		List<EndpointDescription> endpoints = new ArrayList<>();
		for (String method : methods) {
			SecurityRequestSimulation simulation = inspector.simulate(method, path.isEmpty() ? "/" : path, List.of());
			boolean open = !Boolean.FALSE.equals(simulation.granted())
					&& annotations.stream().noneMatch(Endpoints::isRestricting);
			endpoints.add(new EndpointDescription(method, pattern, mapping.handler().toString(),
					(simulation.chain() != null) ? simulation.chain().beanName() : null, access(simulation),
					annotations, open));
		}
		if (anyMethod && endpoints.stream().map(Endpoints::withAnyMethod).distinct().count() == 1) {
			return List.of(withAnyMethod(endpoints.get(0)));
		}
		return endpoints;
	}

	private static String access(SecurityRequestSimulation simulation) {
		if (simulation.rule() != null) {
			return simulation.rule().access();
		}
		return Boolean.FALSE.equals(simulation.granted()) ? "denyAll" : "unsecured";
	}

	private static boolean isRestricting(String annotation) {
		return RESTRICTING.contains(annotation.replaceFirst("\\(.*", "")) && !annotation.contains("\"permitAll");
	}

	private static EndpointDescription withAnyMethod(EndpointDescription endpoint) {
		return new EndpointDescription(ANY, endpoint.pattern(), endpoint.handler(), endpoint.chain(),
				endpoint.access(), endpoint.annotations(), endpoint.open());
	}

	private static Map<String, List<String>> checkedAnnotations(List<SecuredMethodDescription> methods) {
		Map<String, List<String>> annotations = new HashMap<>();
		for (SecuredMethodDescription method : methods) {
			annotations.put(method.className() + "#" + method.method(),
					method.annotations()
						.stream()
						.filter((annotation) -> !method.ignoredAnnotations().contains(annotation))
						.toList());
		}
		return annotations;
	}

	private static String key(HandlerMethod handler) {
		return ClassUtils.getUserClass(handler.getBeanType()).getName() + "#"
				+ SecuredMethods.signature(handler.getMethod());
	}

	private static boolean isErrorController(HandlerMethod handler) {
		String type = handler.getBeanType().getName();
		return type.startsWith("org.springframework.boot.") && type.endsWith("ErrorController");
	}

	/**
	 * @param methods HTTP methods, empty for all
	 * @param patterns path patterns
	 * @param handler method that handles the request
	 */
	record HandlerMapping(Collection<String> methods, Collection<String> patterns, HandlerMethod handler) {
	}

}
