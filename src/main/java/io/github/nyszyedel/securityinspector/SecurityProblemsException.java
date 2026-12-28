package io.github.nyszyedel.securityinspector;

import java.util.List;
import java.util.stream.Collectors;

/**
 * Thrown at startup if {@code security-inspector.fail-on-problems} is set and the security setup has problems.
 */
public class SecurityProblemsException extends RuntimeException {

	private static final long serialVersionUID = 1L;

	SecurityProblemsException(List<String> messages) {
		super("The security setup has problems:%n%n%s".formatted(messages.stream()
			.map((message) -> "- " + message)
			.collect(Collectors.joining(System.lineSeparator()))));
	}

}
