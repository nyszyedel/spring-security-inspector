package io.github.nyszyedel.securityinspector;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationListener;

/**
 * Logs a warning for every method security annotation that is not checked because the matching method security is
 * not enabled.
 */
class IgnoredMethodSecurityLogger implements ApplicationListener<ApplicationReadyEvent> {

	private static final Log logger = LogFactory.getLog(IgnoredMethodSecurityLogger.class);

	private final SecurityFilterChainInspector inspector;

	private final boolean reactive;

	IgnoredMethodSecurityLogger(SecurityFilterChainInspector inspector, boolean reactive) {
		this.inspector = inspector;
		this.reactive = reactive;
	}

	@Override
	public void onApplicationEvent(ApplicationReadyEvent event) {
		for (SecuredMethodDescription method : this.inspector.securedMethods()) {
			for (String annotation : method.ignoredAnnotations()) {
				logger.warn(annotation + " on " + method.beanName() + "." + method.method() + " is not checked. "
						+ advice(annotation, this.reactive));
			}
		}
	}

	static String advice(String annotation, boolean reactive) {
		boolean prePost = annotation.startsWith("@Pre") || annotation.startsWith("@Post");
		if (reactive) {
			return prePost ? "Add @EnableReactiveMethodSecurity to a configuration class."
					: "Reactive method security only checks @PreAuthorize, @PostAuthorize, @PreFilter and @PostFilter.";
		}
		if (annotation.startsWith("@Secured")) {
			return "Add @EnableMethodSecurity(securedEnabled = true) to a configuration class.";
		}
		if (!prePost) {
			return "Add @EnableMethodSecurity(jsr250Enabled = true) to a configuration class.";
		}
		return "Add @EnableMethodSecurity to a configuration class.";
	}

}
