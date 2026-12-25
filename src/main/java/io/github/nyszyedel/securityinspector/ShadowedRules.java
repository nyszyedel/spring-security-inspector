package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BiFunction;
import java.util.function.Predicate;

/**
 * Finds authorization rules that never apply, by checking sample requests against the rules before them.
 */
final class ShadowedRules {

	private ShadowedRules() {
	}

	/**
	 * @param rules rules of a chain in the order they are checked
	 * @param requests creates a request from HTTP method and path
	 */
	static <R> List<ShadowedAuthorizationRule> find(String chain, int order, List<Rule<R>> rules,
			BiFunction<String, String, R> requests) {
		List<ShadowedAuthorizationRule> shadowed = new ArrayList<>();
		for (int i = 1; i < rules.size(); i++) {
			AuthorizationRuleDescription rule = rules.get(i).description();
			for (RequestPatterns.RequestPattern pattern : RequestPatterns.of(rule.requestMatcher())) {
				Rule<R> earlier = shadowing(rules.get(i), rules.subList(0, i), pattern.requests(requests));
				if (earlier != null && !earlier.description().access().equals(rule.access())) {
					shadowed.add(new ShadowedAuthorizationRule(chain, order, pattern.label(), rule,
							earlier.description()));
				}
			}
		}
		return shadowed;
	}

	private static <R> Rule<R> shadowing(Rule<R> rule, List<Rule<R>> earlierRules, List<R> samples) {
		List<R> matching = samples.stream().filter(rule.matcher()).toList();
		if (matching.isEmpty()) {
			return null;
		}
		return earlierRules.stream()
			.filter((earlier) -> isPathBased(earlier.description().requestMatcher()))
			.filter((earlier) -> matching.stream().allMatch(earlier.matcher()))
			.findFirst()
			.orElse(null);
	}

	/**
	 * Sample requests have no headers or parameters, so "not this header" would match all of them.
	 */
	private static boolean isPathBased(String requestMatcher) {
		return !requestMatcher.contains("Not") && !RequestPatterns.of(requestMatcher).isEmpty();
	}

	/**
	 * @param description the rule in words
	 * @param matcher whether the rule applies to a request
	 */
	record Rule<R>(AuthorizationRuleDescription description, Predicate<R> matcher) {
	}

}
