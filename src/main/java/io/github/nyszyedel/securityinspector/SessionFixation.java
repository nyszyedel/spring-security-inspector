package io.github.nyszyedel.securityinspector;

import java.util.List;

import org.springframework.security.web.authentication.session.AbstractSessionFixationProtectionStrategy;

/**
 * A filter chain that keeps the session id when a user logs in, so an attacker who planted the id in the browser before
 * takes over the session afterwards.
 *
 * @param chain bean name of the filter chain, or {@code null} if the chain is not a bean
 * @param order position of the chain in the proxy
 * @param chainMatcher description of the request matcher that selects the chain
 */
public record SessionFixation(String chain, int order, String chainMatcher) {

	static SessionFixation of(SecurityFilterChainDescription chain) {
		return new SessionFixation(chain.beanName(), chain.order(), chain.requestMatcher());
	}

	/**
	 * @param strategy what a login filter does with the session after a login
	 * @return whether the session keeps its id, {@code false} for a strategy of the application, because it may change it
	 */
	static boolean keepsSessionId(Object strategy) {
		if (strategy == null || strategy instanceof AbstractSessionFixationProtectionStrategy
				|| !strategy.getClass().getName().startsWith("org.springframework.security.")) {
			return false;
		}
		return !(PrivateFields.read(strategy, "delegateStrategies") instanceof List<?> delegates)
				|| delegates.stream().allMatch(SessionFixation::keepsSessionId);
	}

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		return ("%s for %s keeps the session id when a user logs in, so an attacker who planted the id in the browser "
				+ "before is logged in as that user, too. Remove sessionFixation().none(), the default changes the id and "
				+ "keeps the attributes of the session.")
			.formatted((this.chain != null) ? "SecurityFilterChain '" + this.chain + "'" : "Chain " + this.order,
					this.chainMatcher);
	}

}
