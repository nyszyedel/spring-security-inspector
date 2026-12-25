package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.core.env.Environment;
import org.springframework.util.StringUtils;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.servlet.HandlerExecutionChain;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.mvc.method.RequestMappingInfoHandlerMapping;
import org.springframework.web.util.ServletRequestPathUtils;

/**
 * Reads the controller methods of Spring MVC. Separate from the inspector, because Spring MVC may be missing.
 */
final class ServletHandlerMappings {

	private ServletHandlerMappings() {
	}

	static List<Endpoints.HandlerMapping> of(ListableBeanFactory beanFactory) {
		String prefix = servletPath(beanFactory);
		List<Endpoints.HandlerMapping> mappings = new ArrayList<>();
		for (RequestMappingInfoHandlerMapping mapping : beanFactory
			.getBeansOfType(RequestMappingInfoHandlerMapping.class)
			.values()) {
			mapping.getHandlerMethods()
				.forEach((info, handler) -> mappings.add(new Endpoints.HandlerMapping(
						info.getMethodsCondition().getMethods().stream().map(Enum::name).sorted().toList(),
						info.getPatternValues().stream().map((pattern) -> prefix + pattern).toList(), handler)));
		}
		return mappings;
	}

	/**
	 * The CORS configuration from {@code @CrossOrigin} and {@code WebMvcConfigurer#addCorsMappings}.
	 * @param preflight a simulated preflight request
	 * @return the configuration, or {@code null} if there is none for the request
	 */
	static CorsConfiguration corsConfiguration(ListableBeanFactory beanFactory, HttpServletRequest preflight) {
		ServletRequestPathUtils.parseAndCache(preflight);
		for (HandlerMapping mapping : beanFactory.getBeanProvider(HandlerMapping.class).orderedStream().toList()) {
			HandlerExecutionChain handler = handler(mapping, preflight);
			if (handler != null) {
				return (handler.getHandler() instanceof CorsConfigurationSource source)
						? source.getCorsConfiguration(preflight) : null;
			}
		}
		return null;
	}

	private static HandlerExecutionChain handler(HandlerMapping mapping, HttpServletRequest request) {
		try {
			return mapping.getHandler(request);
		}
		catch (Exception ex) {
			return null;
		}
	}

	/**
	 * The path of the {@code DispatcherServlet}, which mappings leave out but Spring Security sees.
	 */
	private static String servletPath(ListableBeanFactory beanFactory) {
		Environment environment = beanFactory.getBeanProvider(Environment.class).getIfAvailable();
		String path = (environment != null) ? environment.getProperty("spring.mvc.servlet.path", "") : "";
		return StringUtils.trimTrailingCharacter(path, '/');
	}

}
