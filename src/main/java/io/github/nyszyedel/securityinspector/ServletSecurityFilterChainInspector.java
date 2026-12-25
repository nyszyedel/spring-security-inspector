package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import jakarta.servlet.Filter;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.util.ClassUtils;

/**
 * {@link SecurityFilterChainInspector} for servlet applications. Reads the filter chains of the application's
 * {@link FilterChainProxy}.
 * <p>
 * The proxy is looked up on every call, so the inspector can be created before Spring Security
 * has built its filter chains.
 */
public class ServletSecurityFilterChainInspector implements SecurityFilterChainInspector {

	static final String FILTER_CHAIN_PROXY_BEAN_NAME = "springSecurityFilterChain";

	private static final boolean HANDLER_MAPPINGS_PRESENT = ClassUtils.isPresent(
			"org.springframework.web.servlet.mvc.method.RequestMappingInfoHandlerMapping",
			ServletSecurityFilterChainInspector.class.getClassLoader());

	private final ListableBeanFactory beanFactory;

	public ServletSecurityFilterChainInspector(ListableBeanFactory beanFactory) {
		this.beanFactory = beanFactory;
	}

	@Override
	public List<SecurityFilterChainDescription> describe() {
		List<SecurityFilterChain> chains = filterChains();
		Map<String, SecurityFilterChain> chainBeans = this.beanFactory.getBeansOfType(SecurityFilterChain.class);
		List<SecurityFilterChainDescription> descriptions = new ArrayList<>(chains.size());
		for (int i = 0; i < chains.size(); i++) {
			descriptions.add(describe(i, chains.get(i), chainBeans));
		}
		return descriptions;
	}

	@Override
	public SecurityRequestSimulation simulate(String method, String path, List<String> authorities) {
		HttpServletRequest request = SimulatedRequest.create(method, path, servletContext());
		List<SecurityFilterChain> chains = filterChains();
		for (int i = 0; i < chains.size(); i++) {
			SecurityFilterChain chain = chains.get(i);
			if (chain.matches(request)) {
				SecurityFilterChainDescription description = describe(i, chain,
						this.beanFactory.getBeansOfType(SecurityFilterChain.class));
				AuthorizationResult result = authorize(chain, request, authorities);
				return new SecurityRequestSimulation(method, path, authorities, description, matchingRule(chain, request),
						(result != null) ? result.isGranted() : null, (result != null) ? result.toString() : null);
			}
		}
		return new SecurityRequestSimulation(method, path, authorities, null, null, null, null);
	}

	@Override
	public List<ShadowedSecurityFilterChain> shadowedChains() {
		List<SecurityFilterChain> chains = filterChains();
		Map<String, SecurityFilterChain> chainBeans = this.beanFactory.getBeansOfType(SecurityFilterChain.class);
		List<ShadowedSecurityFilterChain> shadowed = new ArrayList<>();
		ServletContext servletContext = servletContext();
		for (int i = 1; i < chains.size(); i++) {
			if (!(chains.get(i) instanceof DefaultSecurityFilterChain chain)) {
				continue;
			}
			for (RequestPatterns.RequestPattern pattern : RequestPatterns.of(String.valueOf(chain.getRequestMatcher()))) {
				List<HttpServletRequest> requests = pattern
					.requests((method, path) -> SimulatedRequest.create(method, path, servletContext))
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

	@Override
	public List<ShadowedAuthorizationRule> shadowedRules() {
		List<SecurityFilterChain> chains = filterChains();
		Map<String, SecurityFilterChain> chainBeans = this.beanFactory.getBeansOfType(SecurityFilterChain.class);
		ServletContext servletContext = servletContext();
		List<ShadowedAuthorizationRule> shadowed = new ArrayList<>();
		for (int i = 0; i < chains.size(); i++) {
			AuthorizationManager<HttpServletRequest> manager = authorizationManager(chains.get(i));
			if (manager != null) {
				SecurityFilterChain chain = chains.get(i);
				shadowed.addAll(ShadowedRules.find(
						new ShadowedRules.Chain<>(beanName(chain, chainBeans), i, requestMatcher(chain), chain::matches,
								AuthorizationRules.rules(manager)),
						(method, path) -> SimulatedRequest.create(method, path, servletContext)));
			}
		}
		return shadowed;
	}

	@Override
	public List<SecuredMethodDescription> securedMethods() {
		return SecuredMethods.of(this.beanFactory);
	}

	@Override
	public List<EndpointDescription> endpoints() {
		return HANDLER_MAPPINGS_PRESENT ? Endpoints.describe(ServletHandlerMappings.of(this.beanFactory), this) : List.of();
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
		AuthorizationManager<HttpServletRequest> manager = authorizationManager(chain);
		return (manager != null) ? AuthorizationRules.of(manager) : List.of();
	}

	private static AuthorizationRuleDescription matchingRule(SecurityFilterChain chain, HttpServletRequest request) {
		AuthorizationManager<HttpServletRequest> manager = authorizationManager(chain);
		return (manager != null) ? AuthorizationRules.matching(manager, request) : null;
	}

	private static AuthorizationResult authorize(SecurityFilterChain chain, HttpServletRequest request,
			List<String> authorities) {
		Supplier<Authentication> authentication = () -> SimulatedAuthentication.of(authorities);
		AuthorizationManager<HttpServletRequest> manager = authorizationManager(chain);
		return (manager != null) ? manager.authorize(authentication, request) : null;
	}

	private static AuthorizationManager<HttpServletRequest> authorizationManager(SecurityFilterChain chain) {
		for (Filter filter : chain.getFilters()) {
			if (filter instanceof AuthorizationFilter authorizationFilter) {
				return authorizationFilter.getAuthorizationManager();
			}
		}
		return null;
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
