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

	IgnoredMethodSecurityLogger(SecurityFilterChainInspector inspector) {
		this.inspector = inspector;
	}

	@Override
	public void onApplicationEvent(ApplicationReadyEvent event) {
		for (SecuredMethodDescription method : this.inspector.securedMethods()) {
			for (String annotation : method.ignoredAnnotations()) {
				logger.warn(annotation + " on " + method.beanName() + "." + method.method()
						+ " is not checked. Add " + fix(annotation) + " to a configuration class.");
			}
		}
	}

	static String fix(String annotation) {
		if (annotation.startsWith("@Secured")) {
			return "@EnableMethodSecurity(securedEnabled = true)";
		}
		if (annotation.startsWith("@RolesAllowed") || annotation.startsWith("@PermitAll")
				|| annotation.startsWith("@DenyAll")) {
			return "@EnableMethodSecurity(jsr250Enabled = true)";
		}
		return "@EnableMethodSecurity";
	}

}
