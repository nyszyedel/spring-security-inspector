package io.github.nyszyedel.securityinspector;

import reactor.core.publisher.Mono;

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
import org.springframework.security.web.WebAttributes;
import org.springframework.security.web.server.WebFilterChainProxy;

/**
 * Registers the {@link SecurityFilterChainInspector} for servlet or WebFlux applications, startup warnings for
 * shadowed chains and rules, missing CSRF protection, unsafe CORS, open
 * Actuator endpoints, hidden errors, ignored method security annotations and, when Actuator is present, the
 * {@link SecurityFilterChainsEndpoint} and the {@link SecurityInspectorUiEndpoint}.
 * <p>
 * {@link WebAttributes} stands for Spring Security on the classpath, because most of its web classes cannot be loaded
 * in a WebFlux application without the servlet API.
 */
@AutoConfiguration
@ConditionalOnClass(WebAttributes.class)
@ConditionalOnWebApplication
public class SecurityInspectorAutoConfiguration {

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
	static class ServletConfiguration {

		@Bean
		@ConditionalOnMissingBean
		public SecurityFilterChainInspector securityFilterChainInspector(ListableBeanFactory beanFactory) {
			return new ServletSecurityFilterChainInspector(beanFactory);
		}

		@Bean
		@ConditionalOnBooleanProperty(name = "security-inspector.warn-ignored-method-security", matchIfMissing = true)
		IgnoredMethodSecurityLogger ignoredMethodSecurityLogger(SecurityFilterChainInspector inspector) {
			return new IgnoredMethodSecurityLogger(inspector, false);
		}

	}

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
	@ConditionalOnClass({ WebFilterChainProxy.class, Mono.class })
	static class ReactiveConfiguration {

		@Bean
		@ConditionalOnMissingBean
		public SecurityFilterChainInspector securityFilterChainInspector(ListableBeanFactory beanFactory) {
			return new ReactiveSecurityFilterChainInspector(beanFactory);
		}

		@Bean
		@ConditionalOnBooleanProperty(name = "security-inspector.warn-ignored-method-security", matchIfMissing = true)
		IgnoredMethodSecurityLogger ignoredMethodSecurityLogger(SecurityFilterChainInspector inspector) {
			return new IgnoredMethodSecurityLogger(inspector, true);
		}

	}

	@Bean
	@ConditionalOnBooleanProperty(name = "security-inspector.warn-shadowed-chains", matchIfMissing = true)
	ShadowedChainsLogger shadowedChainsLogger(SecurityFilterChainInspector inspector) {
		return new ShadowedChainsLogger(inspector);
	}

	@Bean
	@ConditionalOnBooleanProperty(name = "security-inspector.warn-shadowed-rules", matchIfMissing = true)
	ShadowedRulesLogger shadowedRulesLogger(SecurityFilterChainInspector inspector) {
		return new ShadowedRulesLogger(inspector);
	}

	@Bean
	@ConditionalOnBooleanProperty(name = "security-inspector.warn-missing-csrf", matchIfMissing = true)
	MissingCsrfLogger missingCsrfLogger(SecurityFilterChainInspector inspector) {
		return new MissingCsrfLogger(inspector);
	}

	@Bean
	@ConditionalOnBooleanProperty(name = "security-inspector.warn-unsafe-cors", matchIfMissing = true)
	UnsafeCorsLogger unsafeCorsLogger(SecurityFilterChainInspector inspector) {
		return new UnsafeCorsLogger(inspector);
	}

	@Bean
	@ConditionalOnBooleanProperty(name = "security-inspector.warn-open-actuator", matchIfMissing = true)
	OpenActuatorEndpointsLogger openActuatorEndpointsLogger(SecurityFilterChainInspector inspector) {
		return new OpenActuatorEndpointsLogger(inspector);
	}

	@Bean
	@ConditionalOnBooleanProperty(name = "security-inspector.warn-hidden-errors", matchIfMissing = true)
	HiddenErrorsLogger hiddenErrorsLogger(SecurityFilterChainInspector inspector) {
		return new HiddenErrorsLogger(inspector);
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
