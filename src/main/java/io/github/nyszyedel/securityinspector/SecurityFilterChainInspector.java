package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import jakarta.servlet.Filter;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;

/**
 * Reads the filter chains of the application's {@link FilterChainProxy}.
 * <p>
 * The proxy is looked up on every call, so the inspector can be created before Spring Security
 * has built its filter chains.
 */
public class SecurityFilterChainInspector {

	static final String FILTER_CHAIN_PROXY_BEAN_NAME = "springSecurityFilterChain";

	private final ListableBeanFactory beanFactory;

	public SecurityFilterChainInspector(ListableBeanFactory beanFactory) {
		this.beanFactory = beanFactory;
	}

	/**
	 * @return all filter chains in the order the {@link FilterChainProxy} tries them; empty if
	 * Spring Security is not set up
	 */
	public List<SecurityFilterChainDescription> describe() {
		List<SecurityFilterChain> chains = filterChains();
		Map<String, SecurityFilterChain> chainBeans = this.beanFactory.getBeansOfType(SecurityFilterChain.class);
		List<SecurityFilterChainDescription> descriptions = new ArrayList<>(chains.size());
		for (int i = 0; i < chains.size(); i++) {
			descriptions.add(describe(i, chains.get(i), chainBeans));
		}
		return descriptions;
	}

	/**
	 * Finds the chain that handles a request and evaluates its authorization rules.
	 * <p>
	 * The request carries only method and path, so matchers that look at headers, parameters or the
	 * remote address will not match.
	 * @param method HTTP method, for example {@code GET}
	 * @param path request path without context path, for example {@code /api/orders}
	 * @param authorities authorities of the simulated user, for example {@code ROLE_ADMIN}; empty for an
	 *                    anonymous user
	 * @return the matching chain and the authorization decision
	 */
	public SecurityRequestSimulation simulate(String method, String path, List<String> authorities) {
		HttpServletRequest request = SimulatedRequest.create(method, path, servletContext());
		List<SecurityFilterChain> chains = filterChains();
		for (int i = 0; i < chains.size(); i++) {
			SecurityFilterChain chain = chains.get(i);
			if (chain.matches(request)) {
				SecurityFilterChainDescription description = describe(i, chain,
						this.beanFactory.getBeansOfType(SecurityFilterChain.class));
				AuthorizationResult result = authorize(chain, request, authorities);
				return new SecurityRequestSimulation(method, path, authorities, description,
						(result != null) ? result.isGranted() : null, (result != null) ? result.toString() : null);
			}
		}
		return new SecurityRequestSimulation(method, path, authorities, null, null, null);
	}

	/**
	 * Finds request patterns of chains that never receive requests because an earlier chain matches them first,
	 * for example {@code /api/admin/**} registered after {@code /api/**}.
	 * <p>
	 * Each path pattern is checked with sample requests, so only chains matched by path patterns are covered.
	 * Spring Security itself already rejects a second chain for any request.
	 * @return shadowed patterns in chain order; empty if every chain can be reached
	 */
	public List<ShadowedSecurityFilterChain> shadowedChains() {
		List<SecurityFilterChain> chains = filterChains();
		Map<String, SecurityFilterChain> chainBeans = this.beanFactory.getBeansOfType(SecurityFilterChain.class);
		List<ShadowedSecurityFilterChain> shadowed = new ArrayList<>();
		ServletContext servletContext = servletContext();
		for (int i = 1; i < chains.size(); i++) {
			if (!(chains.get(i) instanceof DefaultSecurityFilterChain chain)) {
				continue;
			}
			for (RequestPatterns.RequestPattern pattern : RequestPatterns.of(chain.getRequestMatcher())) {
				List<HttpServletRequest> requests = pattern.requests(servletContext)
					.stream()
					.filter(chain::matches)
					.toList();
				for (int j = 0; j < i && !requests.isEmpty(); j++) {
					SecurityFilterChain earlier = chains.get(j);
					if (requests.stream().allMatch(earlier::matches)) {
						shadowed.add(new ShadowedSecurityFilterChain(describe(i, chain, chainBeans), pattern.label(),
								describe(j, earlier, chainBeans)));
						break;
					}
				}
			}
		}
		return shadowed;
	}

	/**
	 * Finds bean methods guarded by {@code @PreAuthorize}, {@code @PostAuthorize}, {@code @PreFilter},
	 * {@code @PostFilter}, {@code @Secured}, {@code @RolesAllowed}, {@code @PermitAll} or {@code @DenyAll}.
	 * <p>
	 * Beans are inspected by type without creating them. Spring's own beans are skipped.
	 * @return secured methods sorted by bean name and method
	 */
	public List<SecuredMethodDescription> securedMethods() {
		return SecuredMethods.of(this.beanFactory);
	}

	private List<SecurityFilterChain> filterChains() {
		if (!this.beanFactory.containsBean(FILTER_CHAIN_PROXY_BEAN_NAME)) {
			return List.of();
		}
		Object filter = this.beanFactory.getBean(FILTER_CHAIN_PROXY_BEAN_NAME);
		return (filter instanceof FilterChainProxy proxy) ? proxy.getFilterChains() : List.of();
	}

	private ServletContext servletContext() {
		return this.beanFactory.getBeanProvider(ServletContext.class).getIfAvailable();
	}

	private static SecurityFilterChainDescription describe(int order, SecurityFilterChain chain,
			Map<String, SecurityFilterChain> chainBeans) {
		return new SecurityFilterChainDescription(order, beanName(chain, chainBeans), requestMatcher(chain),
				filterNames(chain), authorizationRules(chain));
	}

	private static List<AuthorizationRuleDescription> authorizationRules(SecurityFilterChain chain) {
		for (Filter filter : chain.getFilters()) {
			if (filter instanceof AuthorizationFilter authorizationFilter) {
				return AuthorizationRules.of(authorizationFilter.getAuthorizationManager());
			}
		}
		return List.of();
	}

	private static AuthorizationResult authorize(SecurityFilterChain chain, HttpServletRequest request,
			List<String> authorities) {
		Supplier<Authentication> authentication = () -> authentication(authorities);
		for (Filter filter : chain.getFilters()) {
			if (filter instanceof AuthorizationFilter authorizationFilter) {
				return authorizationFilter.getAuthorizationManager().authorize(authentication, request);
			}
		}
		return null;
	}

	private static Authentication authentication(List<String> authorities) {
		if (authorities.isEmpty()) {
			return new AnonymousAuthenticationToken("simulation", "anonymousUser",
					AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
		}
		return UsernamePasswordAuthenticationToken.authenticated("user", null,
				AuthorityUtils.createAuthorityList(authorities));
	}

	private static String beanName(SecurityFilterChain chain, Map<String, SecurityFilterChain> chainBeans) {
		for (Map.Entry<String, SecurityFilterChain> entry : chainBeans.entrySet()) {
			if (entry.getValue() == chain) {
				return entry.getKey();
			}
		}
		return null;
	}

	private static String requestMatcher(SecurityFilterChain chain) {
		if (chain instanceof DefaultSecurityFilterChain defaultChain) {
			return String.valueOf(defaultChain.getRequestMatcher());
		}
		return chain.getClass().getName();
	}

	private static List<String> filterNames(SecurityFilterChain chain) {
		return chain.getFilters().stream().map(Filter::getClass).map(Class::getName).toList();
	}

}
