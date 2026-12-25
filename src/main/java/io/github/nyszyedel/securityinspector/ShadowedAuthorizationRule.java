package io.github.nyszyedel.securityinspector;

/**
 * An authorization rule that never applies because an earlier rule of the same chain matches its requests first, or
 * because the chain does not handle them at all.
 *
 * @param chain bean name of the filter chain, or {@code null} if the chain is not a bean
 * @param order position of the chain in the proxy
 * @param chainMatcher description of the request matcher that selects the chain
 * @param pattern the shadowed request pattern of the rule, for example {@code /api/admin/**}
 * @param rule the rule that is shadowed
 * @param shadowedBy the earlier rule that decides instead, or {@code null} if the chain does not handle the requests
 */
public record ShadowedAuthorizationRule(String chain, int order, String chainMatcher, String pattern,
		AuthorizationRuleDescription rule, AuthorizationRuleDescription shadowedBy) {

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		String problem = "%s for %s in %s never applies: ".formatted(this.rule.access(), this.pattern,
				(this.chain != null) ? "SecurityFilterChain '" + this.chain + "'" : "chain " + this.order);
		if (this.shadowedBy == null) {
			return problem + "the chain only handles %s. Move the rule to the chain that handles these requests."
				.formatted(this.chainMatcher);
		}
		return problem + "%s for %s comes first and matches the same requests. Move the more specific rule up."
			.formatted(this.shadowedBy.access(), this.shadowedBy.requestMatcher());
	}

}
