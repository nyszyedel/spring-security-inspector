package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.expression.Expression;
import org.springframework.security.authorization.AuthenticatedAuthorizationManager;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.ObservationAuthorizationManager;
import org.springframework.security.authorization.SingleResultAuthorizationManager;
import org.springframework.security.web.access.expression.WebExpressionAuthorizationManager;
import org.springframework.security.web.access.intercept.RequestMatcherDelegatingAuthorizationManager;
import org.springframework.security.web.util.matcher.RequestMatcherEntry;

/**
 * Reads the rules of an {@code authorizeHttpRequests} configuration. Spring Security keeps them private, so they
 * are read by reflection; an unknown setup yields no rules instead of an error.
 */
final class AuthorizationRules {

	private static final Pattern AUTHORITIES = Pattern.compile("authorities=\\[([^]]*)]");

	private AuthorizationRules() {
	}

	static List<AuthorizationRuleDescription> of(AuthorizationManager<?> manager) {
		return entries(manager).stream().map(AuthorizationRules::describe).toList();
	}

	/**
	 * @return the first rule that matches the request, which is the one Spring Security applies, or {@code null}
	 */
	static AuthorizationRuleDescription matching(AuthorizationManager<?> manager, HttpServletRequest request) {
		return entries(manager).stream()
			.filter((entry) -> entry.getRequestMatcher().matches(request))
			.findFirst()
			.map(AuthorizationRules::describe)
			.orElse(null);
	}

	static List<ShadowedRules.Rule<HttpServletRequest>> rules(AuthorizationManager<?> manager) {
		return entries(manager).stream()
			.map((entry) -> new ShadowedRules.Rule<HttpServletRequest>(describe(entry),
					entry.getRequestMatcher()::matches))
			.toList();
	}

	private static List<RequestMatcherEntry<?>> entries(AuthorizationManager<?> manager) {
		if (manager instanceof ObservationAuthorizationManager<?>
				&& PrivateFields.read(manager, "delegate") instanceof AuthorizationManager<?> delegate) {
			return entries(delegate);
		}
		if (!(manager instanceof RequestMatcherDelegatingAuthorizationManager)
				|| !(PrivateFields.read(manager, "mappings") instanceof List<?> mappings)) {
			return List.of();
		}
		List<RequestMatcherEntry<?>> entries = new ArrayList<>();
		for (Object mapping : mappings) {
			entries.add((RequestMatcherEntry<?>) mapping);
		}
		return entries;
	}

	private static AuthorizationRuleDescription describe(RequestMatcherEntry<?> entry) {
		return new AuthorizationRuleDescription(String.valueOf(entry.getRequestMatcher()), access(entry.getEntry()));
	}

	static String access(Object manager) {
		if (manager == SingleResultAuthorizationManager.permitAll()) {
			return "permitAll";
		}
		if (manager == SingleResultAuthorizationManager.denyAll()) {
			return "denyAll";
		}
		if (manager instanceof AuthorityAuthorizationManager<?>) {
			return authorities(manager.toString());
		}
		if (manager instanceof AuthenticatedAuthorizationManager<?>) {
			return authenticated(PrivateFields.read(manager, "authorizationStrategy"));
		}
		if (manager instanceof WebExpressionAuthorizationManager
				&& PrivateFields.read(manager, "expression") instanceof Expression expression) {
			return expression.getExpressionString();
		}
		return manager.getClass().getSimpleName();
	}

	private static String authorities(String description) {
		Matcher matcher = AUTHORITIES.matcher(description);
		if (!matcher.find()) {
			return description;
		}
		return AccessDescriptions.authorities(List.of(matcher.group(1).split(", ")));
	}

	private static String authenticated(Object strategy) {
		String name = (strategy != null) ? strategy.getClass().getSimpleName() : "";
		return switch (name) {
			case "FullyAuthenticatedAuthorizationStrategy" -> "fullyAuthenticated";
			case "RememberMeAuthorizationStrategy" -> "rememberMe";
			case "AnonymousAuthorizationStrategy" -> "anonymous";
			default -> "authenticated";
		};
	}

}
