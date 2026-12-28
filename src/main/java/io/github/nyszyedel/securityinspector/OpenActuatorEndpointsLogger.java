package io.github.nyszyedel.securityinspector;

import java.util.List;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationListener;

/**
 * Logs a warning if anonymous users can call sensitive Actuator endpoints once the application has started.
 */
class OpenActuatorEndpointsLogger implements ApplicationListener<ApplicationReadyEvent> {

	private static final Log logger = LogFactory.getLog(OpenActuatorEndpointsLogger.class);

	private final SecurityFilterChainInspector inspector;

	OpenActuatorEndpointsLogger(SecurityFilterChainInspector inspector) {
		this.inspector = inspector;
	}

	@Override
	public void onApplicationEvent(ApplicationReadyEvent event) {
		List<OpenActuatorEndpoint> endpoints = this.inspector.openActuatorEndpoints();
		if (!endpoints.isEmpty()) {
			logger.warn(OpenActuatorEndpoint.message(endpoints));
		}
	}

}
