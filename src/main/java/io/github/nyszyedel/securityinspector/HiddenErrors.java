package io.github.nyszyedel.securityinspector;

/**
 * Tells that anonymous users do not see the real errors of open endpoints. The servlet container forwards a failed
 * request to the error page, and Spring Security checks that forward like a request of its own.
 *
 * @param path path of the error page, usually {@code /error}
 * @param chain bean name of the filter chain that denies the error page, or {@code null} if the chain is not a bean
 * @param order position of the chain in the proxy
 * @param rule the rule that denies it, or {@code null} if it is unknown
 * @param example an open endpoint whose errors are hidden, for example {@code POST /api/login}
 */
public record HiddenErrors(String path, String chain, int order, AuthorizationRuleDescription rule, String example) {

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		return ("%s denies the error page %s to anonymous users%s. If a request to an open endpoint such as %s fails, "
				+ "they get a 401, a 403 or the login page instead of the 400, 404 or 500. Add "
				+ "dispatcherTypeMatchers(DispatcherType.ERROR).permitAll() as the first rule.")
			.formatted((this.chain != null) ? "SecurityFilterChain '" + this.chain + "'" : "Chain " + this.order,
					this.path, (this.rule != null) ? " (" + this.rule.access() + ")" : "", this.example);
	}

}
