package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BiFunction;
import java.util.function.Predicate;

/**
 * Finds authorization rules that never apply, by checking sample requests against the chain and the rules before them.
 */
final class ShadowedRules {

	private ShadowedRules() {
	}

	/**
	 * @param chain chain with the rules in the order they are checked
	 * @param requests creates a request from HTTP method and path
	 */
	static <R> List<ShadowedAuthorizationRule> find(Chain<R> chain, BiFunction<String, String, R> requests) {
		List<Rule<R>> rules = chain.rules();
		List<ShadowedAuthorizationRule> shadowed = new ArrayList<>();
		for (int i = 0; i < rules.size(); i++) {
			AuthorizationRuleDescription rule = rules.get(i).description();
			for (RequestPatterns.RequestPattern pattern : RequestPatterns.of(rule.requestMatcher())) {
				List<R> samples = pattern.requests(requests).stream().filter(rules.get(i).matcher()).toList();
				if (samples.isEmpty()) {
					continue;
				}
				if (isOutside(chain, samples)) {
					shadowed.add(new ShadowedAuthorizationRule(chain.beanName(), chain.order(), chain.requestMatcher(),
							pattern.label(), rule, null));
					continue;
				}
				Rule<R> earlier = shadowing(rules.subList(0, i), samples);
				if (earlier != null && !earlier.description().access().equals(rule.access())) {
					shadowed.add(new ShadowedAuthorizationRule(chain.beanName(), chain.order(), chain.requestMatcher(),
							pattern.label(), rule, earlier.description()));
				}
			}
		}
		return shadowed;
	}

	/**
	 * A combination with "and" may ask for a header that sample requests do not have.
	 */
	private static <R> boolean isOutside(Chain<R> chain, List<R> samples) {
		return isPathBased(chain.requestMatcher()) && !chain.requestMatcher().contains("And")
				&& samples.stream().noneMatch(chain.matcher());
	}

	private static <R> Rule<R> shadowing(List<Rule<R>> earlierRules, List<R> samples) {
		return earlierRules.stream()
			.filter((earlier) -> isPathBased(earlier.description().requestMatcher()))
			.filter((earlier) -> samples.stream().allMatch(earlier.matcher()))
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
	 * @param beanName bean name, or {@code null}
	 * @param order position in the proxy
	 * @param requestMatcher description of the request matcher
	 * @param matcher whether the chain handles a request
	 * @param rules rules in the order they are checked
	 */
	record Chain<R>(String beanName, int order, String requestMatcher, Predicate<R> matcher, List<Rule<R>> rules) {
	}

	/**
	 * @param description the rule in words
	 * @param matcher whether the rule applies to a request
	 */
	record Rule<R>(AuthorizationRuleDescription description, Predicate<R> matcher) {
	}

}
