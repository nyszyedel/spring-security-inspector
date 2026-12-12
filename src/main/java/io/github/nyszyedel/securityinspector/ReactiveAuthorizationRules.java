package io.github.nyszyedel.securityinspector;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import reactor.core.publisher.Mono;

import org.springframework.security.authorization.AuthenticatedReactiveAuthorizationManager;
import org.springframework.security.authorization.AuthorityReactiveAuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.authorization.ReactiveAuthorizationManager;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.server.authorization.DelegatingReactiveAuthorizationManager;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcherEntry;

/**
 * Reads the rules of an {@code authorizeExchange} configuration. Spring Security keeps them private, so they are
 * read by reflection; an unknown setup yields no rules instead of an error.
 */
final class ReactiveAuthorizationRules {

	private ReactiveAuthorizationRules() {
	}

	static List<AuthorizationRuleDescription> of(ReactiveAuthorizationManager<?> manager) {
		if (PrivateFields.read(manager, "delegate") instanceof ReactiveAuthorizationManager<?> delegate) {
			return of(delegate);
		}
		if (!(manager instanceof DelegatingReactiveAuthorizationManager)
				|| !(PrivateFields.read(manager, "mappings") instanceof List<?> mappings)) {
			return List.of();
		}
		List<AuthorizationRuleDescription> rules = new ArrayList<>();
		for (Object mapping : mappings) {
			ServerWebExchangeMatcherEntry<?> entry = (ServerWebExchangeMatcherEntry<?>) mapping;
			rules.add(new AuthorizationRuleDescription(ExchangeMatchers.describe(entry.getMatcher()),
					access((ReactiveAuthorizationManager<?>) entry.getEntry())));
		}
		return rules;
	}

	/**
	 * Describes a rule. {@code permitAll()} and {@code denyAll()} are lambdas that ignore the user and the
	 * exchange, so they are recognized by asking them.
	 */
	@SuppressWarnings("unchecked")
	static String access(ReactiveAuthorizationManager<?> manager) {
		if (manager instanceof AuthorityReactiveAuthorizationManager<?>
				&& PrivateFields.read(manager, "authorities") instanceof List<?> authorities) {
			return AccessDescriptions.authorities(authorities.stream()
				.map((authority) -> ((GrantedAuthority) authority).getAuthority())
				.toList());
		}
		if (manager instanceof AuthenticatedReactiveAuthorizationManager<?>) {
			return "authenticated";
		}
		if (manager.getClass().isSynthetic() || manager.getClass().getName().contains("$$Lambda")) {
			try {
				AuthorizationResult result = ((ReactiveAuthorizationManager<Object>) manager)
					.authorize(Mono.empty(), null)
					.block(Duration.ofSeconds(1));
				if (result != null) {
					return result.isGranted() ? "permitAll" : "denyAll";
				}
			}
			catch (RuntimeException ex) {
				// not a constant rule
			}
		}
		return manager.getClass().getSimpleName();
	}

}
