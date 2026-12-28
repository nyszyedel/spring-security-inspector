package io.github.nyszyedel.securityinspector;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationListener;
import org.springframework.core.env.Environment;

/**
 * Logs a warning for every {@link SecurityProblem} once the application has started.
 */
class SecurityProblemsLogger implements ApplicationListener<ApplicationReadyEvent> {

	private static final Log logger = LogFactory.getLog(SecurityProblemsLogger.class);

	private final SecurityFilterChainInspector inspector;

	private final Environment environment;

	SecurityProblemsLogger(SecurityFilterChainInspector inspector, Environment environment) {
		this.inspector = inspector;
		this.environment = environment;
	}

	@Override
	public void onApplicationEvent(ApplicationReadyEvent event) {
		for (SecurityProblem problem : SecurityProblem.values()) {
			if (this.environment.getProperty(problem.property(), Boolean.class, true)) {
				log(problem);
			}
		}
	}

	/**
	 * An exception here would stop an application that works.
	 */
	private void log(SecurityProblem problem) {
		try {
			problem.find(this.inspector).forEach(logger::warn);
		}
		catch (RuntimeException ex) {
			logger.warn("Could not check the security setup. Set " + problem.property() + "=false to skip this check.",
					ex);
		}
	}

}
