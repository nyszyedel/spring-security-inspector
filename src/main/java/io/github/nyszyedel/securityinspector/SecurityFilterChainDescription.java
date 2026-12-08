package io.github.nyszyedel.securityinspector;

import java.util.List;

/**
 * One {@code SecurityFilterChain} as seen by the {@code FilterChainProxy}.
 *
 * @param order position in the proxy; the first chain whose matcher matches handles the request
 * @param beanName name of the {@code SecurityFilterChain} bean, or {@code null} if the chain is not a bean
 *                 (for example chains created by {@code WebSecurityCustomizer#ignoring()})
 * @param requestMatcher description of the request matcher that selects this chain
 * @param filters fully qualified class names of the filters, in invocation order
 * @param authorizationRules rules of the chain's {@code authorizeHttpRequests}, in the order they are checked;
 *                           empty if the chain has none
 */
public record SecurityFilterChainDescription(int order, String beanName, String requestMatcher, List<String> filters,
		List<AuthorizationRuleDescription> authorizationRules) {
}
