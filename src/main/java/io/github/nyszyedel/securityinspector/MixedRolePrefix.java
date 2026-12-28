package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.util.ClassUtils;

/**
 * A role that is checked with the prefix {@code ROLE_} in one place and without it in another, for example with
 * {@code hasRole("ADMIN")} and {@code hasAuthority("ADMIN")}. A user usually has only one of the two authorities, so
 * one of the places lets nobody in.
 *
 * @param role name without prefix, for example {@code ADMIN}
 * @param withPrefix rules and methods that need {@code ROLE_ADMIN}
 * @param withoutPrefix rules and methods that need {@code ADMIN}
 */
public record MixedRolePrefix(String role, List<String> withPrefix, List<String> withoutPrefix) {

	private static final String PREFIX = "ROLE_";

	/** {@code hasRole('A')}, {@code hasAnyAuthority('A', 'B')}, but also the annotations that take names. */
	private static final Pattern CHECK = Pattern.compile("(?:has(?:Any|All)?|@)(Role|Authorit|Secured|RolesAllowed)[a-z]*\\(([^)]*)\\)");

	private static final Pattern NAME = Pattern.compile("['\"]([^'\"]+)['\"]");

	static List<MixedRolePrefix> find(SecurityFilterChainInspector inspector, ListableBeanFactory beanFactory) {
		// With another prefix the names in rules and annotations mean something else.
		if (changesPrefix(beanFactory)) {
			return List.of();
		}
		Map<String, List<String>> placesByAuthority = new TreeMap<>();
		for (SecurityFilterChainDescription chain : inspector.describe()) {
			String name = (chain.beanName() != null) ? "'" + chain.beanName() + "'" : String.valueOf(chain.order());
			for (AuthorizationRuleDescription rule : chain.authorizationRules()) {
				addPlace(placesByAuthority, authorities(rule.access()),
						"%s for %s in chain %s".formatted(rule.access(), rule.requestMatcher(), name));
			}
		}
		for (SecuredMethodDescription method : inspector.securedMethods()) {
			List<String> checked = new ArrayList<>(method.annotations());
			checked.removeAll(method.ignoredAnnotations());
			for (String annotation : checked) {
				addPlace(placesByAuthority, authorities(annotation),
						"%s at %s.%s".formatted(annotation, method.beanName(), method.method()));
			}
		}
		return placesByAuthority.entrySet()
			.stream()
			.filter((entry) -> placesByAuthority.containsKey(PREFIX + entry.getKey()))
			.map((entry) -> new MixedRolePrefix(entry.getKey(), placesByAuthority.get(PREFIX + entry.getKey()),
					entry.getValue()))
			.toList();
	}

	/** The class is in spring-security-config, which an application does not need. */
	private static boolean changesPrefix(ListableBeanFactory beanFactory) {
		String defaults = "org.springframework.security.config.core.GrantedAuthorityDefaults";
		return ClassUtils.isPresent(defaults, null)
				&& beanFactory.getBeanNamesForType(ClassUtils.resolveClassName(defaults, null), true, false).length > 0;
	}

	/**
	 * A place that accepts both authorities on purpose, for example during a migration, lets every user in.
	 */
	private static void addPlace(Map<String, List<String>> placesByAuthority, Set<String> authorities, String place) {
		for (String authority : authorities) {
			String other = authority.startsWith(PREFIX) ? authority.substring(PREFIX.length()) : PREFIX + authority;
			if (!authorities.contains(other)) {
				placesByAuthority.computeIfAbsent(authority, (key) -> new ArrayList<>()).add(place);
			}
		}
	}

	private static Set<String> authorities(String access) {
		Set<String> authorities = new TreeSet<>();
		Matcher check = CHECK.matcher(access);
		while (check.find()) {
			boolean role = check.group(1).startsWith("Role");
			NAME.matcher(check.group(2))
				.results()
				.map((name) -> name.group(1))
				.map((name) -> (role && !name.startsWith(PREFIX)) ? PREFIX + name : name)
				.forEach(authorities::add);
		}
		return authorities;
	}

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		return ("Role %1$s is checked with and without the prefix ROLE_, so a user who passes one check fails the other. "
				+ "These need the authority ROLE_%1$s: %2$s. These need %1$s: %3$s. Use hasRole everywhere if the users "
				+ "have ROLE_%1$s, or hasAuthority if they have %1$s.")
			.formatted(this.role, listed(this.withPrefix), listed(this.withoutPrefix));
	}

	private static String listed(List<String> places) {
		String first = places.stream().limit(3).collect(Collectors.joining(", "));
		return (places.size() > 3) ? first + " and " + (places.size() - 3) + " more" : first;
	}

}
