package io.github.nyszyedel.securityinspector;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Shows the problems without a stack trace.
 */
class SecurityProblemsFailureAnalyzer extends AbstractFailureAnalyzer<SecurityProblemsException> {

	@Override
	protected FailureAnalysis analyze(Throwable rootFailure, SecurityProblemsException cause) {
		return new FailureAnalysis(cause.getMessage(),
				"Fix the problems. To accept one, set the property in brackets to false. To start anyway, remove "
						+ "security-inspector.fail-on-problems.",
				cause);
	}

}
