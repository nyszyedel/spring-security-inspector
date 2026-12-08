package io.github.nyszyedel.securityinspector;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.springframework.expression.Expression;
import org.springframework.security.authorization.AuthenticatedAuthorizationManager;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.ObservationAuthorizationManager;
import org.springframework.security.authorization.SingleResultAuthorizationManager;
import org.springframework.security.web.access.expression.WebExpressionAuthorizationManager;
import org.springframework.security.web.access.intercept.RequestMatcherDelegatingAuthorizationManager;
import org.springframework.security.web.util.matcher.RequestMatcherEntry;
import org.springframework.util.ReflectionUtils;

/**
 * Reads the rules of an {@code authorizeHttpRequests} configuration. Spring Security keeps them private, so they
 * are read by reflection; an unknown setup yields no rules instead of an error.
 */
final class AuthorizationRules {

	private static final Pattern AUTHORITIES = Pattern.compile("authorities=\\[([^]]*)]");

	private AuthorizationRules() {
	}

	static List<AuthorizationRuleDescription> of(AuthorizationManager<?> manager) {
		if (manager instanceof ObservationAuthorizationManager<?>
				&& field(manager, "delegate") instanceof AuthorizationManager<?> delegate) {
			return of(delegate);
		}
		if (!(manager instanceof RequestMatcherDelegatingAuthorizationManager)
				|| !(field(manager, "mappings") instanceof List<?> mappings)) {
			return List.of();
		}
		List<AuthorizationRuleDescription> rules = new ArrayList<>();
		for (Object mapping : mappings) {
			RequestMatcherEntry<?> entry = (RequestMatcherEntry<?>) mapping;
			rules.add(new AuthorizationRuleDescription(String.valueOf(entry.getRequestMatcher()),
					access(entry.getEntry())));
		}
		return rules;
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
			return authenticated(field(manager, "authorizationStrategy"));
		}
		if (manager instanceof WebExpressionAuthorizationManager
				&& field(manager, "expression") instanceof Expression expression) {
			return expression.getExpressionString();
		}
		return manager.getClass().getSimpleName();
	}

	private static String authorities(String description) {
		Matcher matcher = AUTHORITIES.matcher(description);
		if (!matcher.find()) {
			return description;
		}
		List<String> authorities = Stream.of(matcher.group(1).split(", ")).sorted().toList();
		if (authorities.stream().allMatch((authority) -> authority.startsWith("ROLE_"))) {
			return call((authorities.size() == 1) ? "hasRole" : "hasAnyRole",
					authorities.stream().map((authority) -> authority.substring(5)).toList());
		}
		return call((authorities.size() == 1) ? "hasAuthority" : "hasAnyAuthority", authorities);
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

	private static String call(String method, List<String> arguments) {
		return arguments.stream().map((argument) -> "'" + argument + "'")
			.collect(Collectors.joining(", ", method + "(", ")"));
	}

	private static Object field(Object target, String name) {
		Field field = ReflectionUtils.findField(target.getClass(), name);
		if (field == null) {
			return null;
		}
		ReflectionUtils.makeAccessible(field);
		return ReflectionUtils.getField(field, target);
	}

}
