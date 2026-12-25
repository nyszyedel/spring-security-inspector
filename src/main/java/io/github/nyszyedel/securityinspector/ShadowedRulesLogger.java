package io.github.nyszyedel.securityinspector;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationListener;

/**
 * Logs a warning for every authorization rule that never applies once the application has started.
 */
class ShadowedRulesLogger implements ApplicationListener<ApplicationReadyEvent> {

	private static final Log logger = LogFactory.getLog(ShadowedRulesLogger.class);

	private final SecurityFilterChainInspector inspector;

	ShadowedRulesLogger(SecurityFilterChainInspector inspector) {
		this.inspector = inspector;
	}

	@Override
	public void onApplicationEvent(ApplicationReadyEvent event) {
		for (ShadowedAuthorizationRule shadowed : this.inspector.shadowedRules()) {
			logger.warn(shadowed.message());
		}
	}

}
