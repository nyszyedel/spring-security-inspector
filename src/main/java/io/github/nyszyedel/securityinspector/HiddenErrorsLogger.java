package io.github.nyszyedel.securityinspector;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationListener;

/**
 * Logs a warning once the application has started if anonymous users do not see the real errors of open endpoints.
 */
class HiddenErrorsLogger implements ApplicationListener<ApplicationReadyEvent> {

	private static final Log logger = LogFactory.getLog(HiddenErrorsLogger.class);

	private final SecurityFilterChainInspector inspector;

	HiddenErrorsLogger(SecurityFilterChainInspector inspector) {
		this.inspector = inspector;
	}

	@Override
	public void onApplicationEvent(ApplicationReadyEvent event) {
		HiddenErrors hidden = this.inspector.hiddenErrors();
		if (hidden != null) {
			logger.warn(hidden.message());
		}
	}

}
