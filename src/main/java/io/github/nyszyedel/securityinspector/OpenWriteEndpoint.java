package io.github.nyszyedel.securityinspector;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.lang.Nullable;

/**
 * An endpoint for {@code PUT}, {@code PATCH} or {@code DELETE} that anonymous users can call because of a rule that is
 * probably too wide, for example {@code requestMatchers("/api/**").permitAll()}.
 *
 * @param endpoint method and path pattern, for example {@code DELETE /api/orders/{id}}
 * @param handler controller method that handles the request
 * @param rule the rule that lets everybody in, or {@code null} if the chain checks no rules
 */
public record OpenWriteEndpoint(String endpoint, String handler, @Nullable AuthorizationRuleDescription rule) {

	/** POST is left out, because logins, registrations and webhooks have to be open. */
	private static final Set<String> WRITING = Set.of("PUT", "PATCH", "DELETE");

	private static final int EXAMPLES = 5;

	static List<OpenWriteEndpoint> find(SecurityFilterChainInspector inspector) {
		return inspector.endpoints()
			.stream()
			.filter((endpoint) -> endpoint.open() && WRITING.contains(endpoint.method()))
			.filter((endpoint) -> !endpoint.handler().startsWith("Actuator"))
			.filter((endpoint) -> isByAccident(endpoint, simulate(endpoint, inspector)))
			.map((endpoint) -> new OpenWriteEndpoint(endpoint.method() + " " + endpoint.pattern(), endpoint.handler(),
					simulate(endpoint, inspector).rule()))
			.toList();
	}

	private static SecurityRequestSimulation simulate(EndpointDescription endpoint, SecurityFilterChainInspector inspector) {
		return inspector.simulate(endpoint.method(), Endpoints.samplePath(endpoint.pattern()), List.of());
	}

	/**
	 * Chains without filters come from {@code WebSecurityCustomizer#ignoring()}, and endpoints without a chain are
	 * reported as {@link UnhandledEndpoint}.
	 */
	private static boolean isByAccident(EndpointDescription endpoint, SecurityRequestSimulation simulation) {
		if (simulation.chain() == null || simulation.chain().filters().isEmpty()) {
			return false;
		}
		return simulation.rule() == null || RequestPatterns.of(simulation.rule().requestMatcher())
			.stream()
			.map(RequestPatterns.RequestPattern::label)
			.noneMatch((label) -> label.equals(endpoint.pattern()) || label.startsWith(endpoint.method() + " "));
	}

	private String describe() {
		return this.endpoint + ((this.rule != null) ? " because of " + this.rule.access() + " for " + this.rule.requestMatcher()
				: " because its chain has no authorizeHttpRequests");
	}

	/**
	 * @param endpoints at least one endpoint
	 * @return a log message that explains the problem and how to fix it
	 */
	public static String message(List<OpenWriteEndpoint> endpoints) {
		String examples = endpoints.stream()
			.limit(EXAMPLES)
			.map(OpenWriteEndpoint::describe)
			.collect(Collectors.joining(", "));
		int more = endpoints.size() - EXAMPLES;
		return "Everybody can change data without a login: " + examples + ((more > 0) ? " and " + more + " more" : "")
				+ ". Open only what has to be open, for example with requestMatchers(HttpMethod.GET, ...).permitAll(). "
				+ "An endpoint that is open on purpose needs a rule with its method or its exact path.";
	}

}
