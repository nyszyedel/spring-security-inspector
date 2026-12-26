package io.github.nyszyedel.securityinspector;

/**
 * A filter chain that accepts the session of a logged-in user but does not check CSRF tokens, so other websites can
 * send requests in the name of the user.
 *
 * @param chain bean name of the filter chain, or {@code null} if the chain is not a bean
 * @param order position of the chain in the proxy
 * @param chainMatcher description of the request matcher that selects the chain
 */
public record MissingCsrfProtection(String chain, int order, String chainMatcher) {

	static MissingCsrfProtection of(SecurityFilterChainDescription chain) {
		return new MissingCsrfProtection(chain.beanName(), chain.order(), chain.requestMatcher());
	}

	/**
	 * Requests that everybody may send need no session, so there is nothing to protect.
	 */
	static boolean needsLogin(SecurityFilterChainDescription chain) {
		return chain.authorizationRules()
			.stream()
			.anyMatch((rule) -> !rule.access().equals("permitAll") && !rule.access().equals("denyAll"));
	}

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		return ("%s for %s accepts the session of a logged-in user but does not check CSRF tokens, so other websites "
				+ "can send requests in the user's name. Remove csrf.disable(), or make the chain stateless if its "
				+ "clients send a token or password with every request.")
			.formatted((this.chain != null) ? "SecurityFilterChain '" + this.chain + "'" : "Chain " + this.order,
					this.chainMatcher);
	}

}
