package io.github.nyszyedel.securityinspector;

import java.util.List;

/**
 * What Spring Security would do with a request.
 *
 * @param method HTTP method of the simulated request
 * @param path path of the simulated request, without context path
 * @param authorities authorities of the simulated user; empty for an anonymous user
 * @param chain the first chain whose matcher matches, or {@code null} if no chain handles the request
 * @param rule the first authorization rule of the chain that matches the request, or {@code null} if none does
 * @param granted whether the chain's {@code AuthorizationFilter} grants access, or {@code null} if the chain
 *                has no {@code AuthorizationFilter}
 * @param decision the authorization decision as reported by Spring Security, or {@code null} if the chain has
 *                 no {@code AuthorizationFilter}
 * @param csrfTokenRequired whether the request is rejected without a CSRF token even if access is granted, or
 *                          {@code null} if no chain handles the request
 * @param cors whether a page from another origin can send the request, or {@code null} if no origin was given
 */
public record SecurityRequestSimulation(String method, String path, List<String> authorities,
		SecurityFilterChainDescription chain, AuthorizationRuleDescription rule, Boolean granted, String decision,
		Boolean csrfTokenRequired, CorsSimulation cors) {

	public SecurityRequestSimulation(String method, String path, List<String> authorities,
			SecurityFilterChainDescription chain, AuthorizationRuleDescription rule, Boolean granted, String decision) {
		this(method, path, authorities, chain, rule, granted, decision, null, null);
	}

	SecurityRequestSimulation withCors(CorsSimulation cors) {
		return new SecurityRequestSimulation(this.method, this.path, this.authorities, this.chain, this.rule,
				this.granted, this.decision, this.csrfTokenRequired, cors);
	}

	SecurityRequestSimulation withCsrfTokenRequired(boolean required) {
		return new SecurityRequestSimulation(this.method, this.path, this.authorities, this.chain, this.rule,
				this.granted, this.decision, required, this.cors);
	}

}
