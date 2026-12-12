package io.github.nyszyedel.securityinspector;

import java.util.List;
import java.util.stream.Collectors;

/**
 * Describes what an authorization rule requires in the words of the configuration DSL, for example
 * {@code hasAnyRole('OPS', 'SRE')}.
 */
final class AccessDescriptions {

	private AccessDescriptions() {
	}

	static String authorities(List<String> authorities) {
		List<String> sorted = authorities.stream().sorted().toList();
		if (sorted.stream().allMatch((authority) -> authority.startsWith("ROLE_"))) {
			return call((sorted.size() == 1) ? "hasRole" : "hasAnyRole",
					sorted.stream().map((authority) -> authority.substring(5)).toList());
		}
		return call((sorted.size() == 1) ? "hasAuthority" : "hasAnyAuthority", sorted);
	}

	private static String call(String method, List<String> arguments) {
		return arguments.stream().map((argument) -> "'" + argument + "'")
			.collect(Collectors.joining(", ", method + "(", ")"));
	}

}
