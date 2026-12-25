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
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcherEntry;
import org.springframework.web.server.ServerWebExchange;

/**
 * Reads the rules of an {@code authorizeExchange} configuration. Spring Security keeps them private, so they are
 * read by reflection; an unknown setup yields no rules instead of an error.
 */
final class ReactiveAuthorizationRules {

	private static final Duration TIMEOUT = Duration.ofSeconds(1);

	private ReactiveAuthorizationRules() {
	}

	static List<AuthorizationRuleDescription> of(ReactiveAuthorizationManager<?> manager) {
		return entries(manager).stream().map(ReactiveAuthorizationRules::describe).toList();
	}

	/**
	 * @return the first rule that matches the exchange, which is the one Spring Security applies, or {@code null}
	 */
	static AuthorizationRuleDescription matching(ReactiveAuthorizationManager<?> manager, ServerWebExchange exchange) {
		return entries(manager).stream()
			.filter((entry) -> matches(entry.getMatcher(), exchange))
			.findFirst()
			.map(ReactiveAuthorizationRules::describe)
			.orElse(null);
	}

	static List<ShadowedRules.Rule<ServerWebExchange>> rules(ReactiveAuthorizationManager<?> manager) {
		return entries(manager).stream()
			.map((entry) -> new ShadowedRules.Rule<ServerWebExchange>(describe(entry),
					(exchange) -> matches(entry.getMatcher(), exchange)))
			.toList();
	}

	private static boolean matches(ServerWebExchangeMatcher matcher, ServerWebExchange exchange) {
		ServerWebExchangeMatcher.MatchResult result = matcher.matches(exchange).block(TIMEOUT);
		return result != null && result.isMatch();
	}

	private static List<ServerWebExchangeMatcherEntry<?>> entries(ReactiveAuthorizationManager<?> manager) {
		if (PrivateFields.read(manager, "delegate") instanceof ReactiveAuthorizationManager<?> delegate) {
			return entries(delegate);
		}
		if (!(manager instanceof DelegatingReactiveAuthorizationManager)
				|| !(PrivateFields.read(manager, "mappings") instanceof List<?> mappings)) {
			return List.of();
		}
		List<ServerWebExchangeMatcherEntry<?>> entries = new ArrayList<>();
		for (Object mapping : mappings) {
			entries.add((ServerWebExchangeMatcherEntry<?>) mapping);
		}
		return entries;
	}

	private static AuthorizationRuleDescription describe(ServerWebExchangeMatcherEntry<?> entry) {
		return new AuthorizationRuleDescription(ExchangeMatchers.describe(entry.getMatcher()),
				access((ReactiveAuthorizationManager<?>) entry.getEntry()));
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
					.block(TIMEOUT);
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
