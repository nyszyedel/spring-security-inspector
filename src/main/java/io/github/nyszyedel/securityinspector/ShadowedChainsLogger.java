package io.github.nyszyedel.securityinspector;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationListener;

/**
 * Logs a warning for every shadowed filter chain once the application has started.
 */
class ShadowedChainsLogger implements ApplicationListener<ApplicationReadyEvent> {

	private static final Log logger = LogFactory.getLog(ShadowedChainsLogger.class);

	private final SecurityFilterChainInspector inspector;

	ShadowedChainsLogger(SecurityFilterChainInspector inspector) {
		this.inspector = inspector;
	}

	@Override
	public void onApplicationEvent(ApplicationReadyEvent event) {
		for (ShadowedSecurityFilterChain shadowed : this.inspector.shadowedChains()) {
			logger.warn(shadowed.message());
		}
	}

}
