package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import jakarta.servlet.Filter;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;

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
		FilterChainProxy proxy = findFilterChainProxy();
		if (proxy == null) {
			return List.of();
		}
		Map<String, SecurityFilterChain> chainBeans = this.beanFactory.getBeansOfType(SecurityFilterChain.class);
		List<SecurityFilterChain> chains = proxy.getFilterChains();
		List<SecurityFilterChainDescription> descriptions = new ArrayList<>(chains.size());
		for (int i = 0; i < chains.size(); i++) {
			SecurityFilterChain chain = chains.get(i);
			descriptions.add(new SecurityFilterChainDescription(i, beanName(chain, chainBeans), requestMatcher(chain),
					filterNames(chain)));
		}
		return descriptions;
	}

	private FilterChainProxy findFilterChainProxy() {
		if (!this.beanFactory.containsBean(FILTER_CHAIN_PROXY_BEAN_NAME)) {
			return null;
		}
		Object filter = this.beanFactory.getBean(FILTER_CHAIN_PROXY_BEAN_NAME);
		return (filter instanceof FilterChainProxy proxy) ? proxy : null;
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
