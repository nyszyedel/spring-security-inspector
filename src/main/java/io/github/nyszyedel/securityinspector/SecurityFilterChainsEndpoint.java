package io.github.nyszyedel.securityinspector;

import java.util.List;

import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;

/**
 * Actuator endpoint {@code /actuator/securityfilterchains} that lists all Spring Security filter
 * chains in the order they are tried.
 */
@Endpoint(id = "securityfilterchains")
public class SecurityFilterChainsEndpoint {

	private final SecurityFilterChainInspector inspector;

	public SecurityFilterChainsEndpoint(SecurityFilterChainInspector inspector) {
		this.inspector = inspector;
	}

	@ReadOperation
	public SecurityFilterChainsReport securityFilterChains() {
		return new SecurityFilterChainsReport(this.inspector.describe());
	}

	/**
	 * Response of the endpoint.
	 *
	 * @param chains filter chains in the order they are tried
	 */
	public record SecurityFilterChainsReport(List<SecurityFilterChainDescription> chains) {
	}

}
