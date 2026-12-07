package io.github.nyszyedel.securityinspector;

/**
 * A request pattern of a chain that never receives requests because an earlier chain matches them first.
 *
 * @param chain the chain that is shadowed
 * @param pattern the shadowed request pattern of the chain, for example {@code /api/admin/**}
 * @param shadowedBy the earlier chain that handles these requests instead
 */
public record ShadowedSecurityFilterChain(SecurityFilterChainDescription chain, String pattern,
		SecurityFilterChainDescription shadowedBy) {

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		return "SecurityFilterChain '%s' never handles %s: '%s' (order %d, %s) is tried first and matches the same requests. Give '%s' a lower @Order."
			.formatted(name(this.chain), this.pattern, name(this.shadowedBy), this.shadowedBy.order(),
					this.shadowedBy.requestMatcher(), name(this.chain));
	}

	private static String name(SecurityFilterChainDescription description) {
		return (description.beanName() != null) ? description.beanName() : "chain " + description.order();
	}

}
