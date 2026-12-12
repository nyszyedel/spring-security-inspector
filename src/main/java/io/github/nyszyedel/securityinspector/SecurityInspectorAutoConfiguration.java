package io.github.nyszyedel.securityinspector;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.boot.actuate.autoconfigure.endpoint.condition.ConditionalOnAvailableEndpoint;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.web.FilterChainProxy;

/**
 * Registers the {@link SecurityFilterChainInspector}, startup warnings for shadowed chains and ignored method
 * security annotations and, when Actuator is present, the {@link SecurityFilterChainsEndpoint} and the
 * {@link SecurityInspectorUiEndpoint}.
 */
@AutoConfiguration
@ConditionalOnClass(FilterChainProxy.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class SecurityInspectorAutoConfiguration {

	@Bean
	@ConditionalOnMissingBean
	public SecurityFilterChainInspector securityFilterChainInspector(ListableBeanFactory beanFactory) {
		return new ServletSecurityFilterChainInspector(beanFactory);
	}

	@Bean
	@ConditionalOnBooleanProperty(name = "security-inspector.warn-shadowed-chains", matchIfMissing = true)
	ShadowedChainsLogger shadowedChainsLogger(SecurityFilterChainInspector inspector) {
		return new ShadowedChainsLogger(inspector);
	}

	@Bean
	@ConditionalOnBooleanProperty(name = "security-inspector.warn-ignored-method-security", matchIfMissing = true)
	IgnoredMethodSecurityLogger ignoredMethodSecurityLogger(SecurityFilterChainInspector inspector) {
		return new IgnoredMethodSecurityLogger(inspector);
	}

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnClass(Endpoint.class)
	static class EndpointConfiguration {

		@Bean
		@ConditionalOnMissingBean
		@ConditionalOnAvailableEndpoint
		public SecurityFilterChainsEndpoint securityFilterChainsEndpoint(SecurityFilterChainInspector inspector) {
			return new SecurityFilterChainsEndpoint(inspector);
		}

		@Bean
		@ConditionalOnMissingBean
		@ConditionalOnAvailableEndpoint
		public SecurityInspectorUiEndpoint securityInspectorUiEndpoint() {
			return new SecurityInspectorUiEndpoint();
		}

	}

}
