package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.web.reactive.result.method.RequestMappingInfoHandlerMapping;
import org.springframework.web.util.pattern.PathPattern;

/**
 * Reads the controller methods of Spring WebFlux.
 */
final class ReactiveHandlerMappings {

	private ReactiveHandlerMappings() {
	}

	static List<Endpoints.HandlerMapping> of(ListableBeanFactory beanFactory) {
		List<Endpoints.HandlerMapping> mappings = new ArrayList<>();
		for (RequestMappingInfoHandlerMapping mapping : beanFactory
			.getBeansOfType(RequestMappingInfoHandlerMapping.class)
			.values()) {
			mapping.getHandlerMethods()
				.forEach((info, handler) -> mappings.add(new Endpoints.HandlerMapping(
						info.getMethodsCondition().getMethods().stream().map(Enum::name).sorted().toList(),
						info.getPatternsCondition()
							.getPatterns()
							.stream()
							.map(PathPattern::getPatternString)
							.toList(),
						handler)));
		}
		return mappings;
	}

}
