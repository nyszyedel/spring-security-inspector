package io.github.nyszyedel.securityinspector;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationListener;

/**
 * Logs a warning for every filter chain that shares sessions with every website once the application has started.
 */
class UnsafeCorsLogger implements ApplicationListener<ApplicationReadyEvent> {

	private static final Log logger = LogFactory.getLog(UnsafeCorsLogger.class);

	private final SecurityFilterChainInspector inspector;

	UnsafeCorsLogger(SecurityFilterChainInspector inspector) {
		this.inspector = inspector;
	}

	@Override
	public void onApplicationEvent(ApplicationReadyEvent event) {
		for (UnsafeCors unsafe : this.inspector.unsafeCors()) {
			logger.warn(unsafe.message());
		}
	}

}
