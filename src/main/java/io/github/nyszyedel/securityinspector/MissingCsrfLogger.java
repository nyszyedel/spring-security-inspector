package io.github.nyszyedel.securityinspector;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationListener;

/**
 * Logs a warning for every filter chain that uses sessions without CSRF protection once the application has started.
 */
class MissingCsrfLogger implements ApplicationListener<ApplicationReadyEvent> {

	private static final Log logger = LogFactory.getLog(MissingCsrfLogger.class);

	private final SecurityFilterChainInspector inspector;

	MissingCsrfLogger(SecurityFilterChainInspector inspector) {
		this.inspector = inspector;
	}

	@Override
	public void onApplicationEvent(ApplicationReadyEvent event) {
		for (MissingCsrfProtection missing : this.inspector.missingCsrfProtection()) {
			logger.warn(missing.message());
		}
	}

}
