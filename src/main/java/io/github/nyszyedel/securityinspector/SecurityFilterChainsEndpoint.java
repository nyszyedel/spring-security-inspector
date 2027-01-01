package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;

import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.Selector;
import org.springframework.lang.Nullable;
import org.springframework.util.StringUtils;

/**
 * Actuator endpoint {@code /actuator/securityfilterchains}.
 * <ul>
 * <li>{@code GET /actuator/securityfilterchains} lists all chains in the order they are tried.</li>
 * <li>{@code GET /actuator/securityfilterchains/api/orders?method=POST&roles=ADMIN} shows which chain handles
 * {@code POST /api/orders} and whether a user with {@code ROLE_ADMIN} is allowed.</li>
 * </ul>
 */
@Endpoint(id = "securityfilterchains")
public class SecurityFilterChainsEndpoint {

	private final SecurityFilterChainInspector inspector;

	public SecurityFilterChainsEndpoint(SecurityFilterChainInspector inspector) {
		this.inspector = inspector;
	}

	@ReadOperation
	public SecurityFilterChainsReport securityFilterChains() {
		return new SecurityFilterChainsReport(this.inspector.describe(), this.inspector.shadowedChains(),
				this.inspector.shadowedRules(), this.inspector.unhandledEndpoints(), this.inspector.missingCsrfProtection(),
				this.inspector.unsafeCors(), this.inspector.missingFrameOptions(), this.inspector.sessionFixations(), this.inspector.openWriteEndpoints(), this.inspector.openActuatorEndpoints(),
				this.inspector.openH2Consoles(), this.inspector.hiddenErrors(),
				this.inspector.weakPasswordEncoders(), this.inspector.uncheckedAudiences(),
				this.inspector.mixedRolePrefixes(), this.inspector.repeatedFilters(),
				this.inspector.securedMethods(), this.inspector.endpoints());
	}

	/**
	 * @param path request path segments
	 * @param method HTTP method, {@code GET} if absent
	 * @param roles comma-separated roles, {@code ROLE_} is added if missing; anonymous user if absent
	 * @param authorities comma-separated authorities used as they are, for example {@code SCOPE_read}
	 * @param origin origin of a page that sends the request with JavaScript, to check CORS as well
	 * @param headers comma-separated headers that the page sets, for example {@code Authorization}
	 * @return what Spring Security would do with the request
	 */
	@ReadOperation
	public SecurityRequestSimulation simulate(@Selector(match = Selector.Match.ALL_REMAINING) String[] path,
			@Nullable String method, @Nullable String roles, @Nullable String authorities,
			@Nullable String origin, @Nullable String headers) {
		List<String> granted = new ArrayList<>();
		for (String role : StringUtils.tokenizeToStringArray(roles, ",")) {
			granted.add(role.startsWith("ROLE_") ? role : "ROLE_" + role);
		}
		granted.addAll(List.of(StringUtils.tokenizeToStringArray(authorities, ",")));
		String httpMethod = StringUtils.hasText(method) ? method.toUpperCase() : "GET";
		String requestPath = "/" + String.join("/", path);
		SecurityRequestSimulation simulation = this.inspector.simulate(httpMethod, requestPath, granted);
		if (!StringUtils.hasText(origin)) {
			return simulation;
		}
		return simulation.withCors(this.inspector.simulateCors(origin.strip(), httpMethod, requestPath,
				List.of(StringUtils.tokenizeToStringArray(headers, ","))));
	}

	/**
	 * Response of the endpoint.
	 *
	 * @param chains filter chains in the order they are tried
	 * @param shadowed request patterns that never reach their chain because an earlier chain matches them
	 * @param shadowedRules authorization rules that never apply because an earlier rule matches first
	 * @param unhandledEndpoints endpoints that no chain handles, so everybody can call them
	 * @param missingCsrfProtection chains that accept the session of a logged-in user without checking CSRF tokens
	 * @param unsafeCors chains that share the session of a logged-in user with every website
	 * @param missingFrameOptions chains whose pages every website can show in a frame
	 * @param sessionFixations chains that keep the session id when a user logs in
	 * @param openWriteEndpoints endpoints for PUT, PATCH and DELETE that anonymous users can call, probably by accident
	 * @param openActuatorEndpoints sensitive Actuator endpoints that anonymous users can call
	 * @param openH2Consoles web consoles of the H2 database that anonymous users can open
	 * @param hiddenErrors why anonymous users do not see the real errors of open endpoints; {@code null} if they do
	 * @param weakPasswordEncoders password encoders that do not protect new passwords
	 * @param uncheckedAudiences JWT decoders that accept tokens issued for other applications
	 * @param mixedRolePrefixes roles that are checked with and without the prefix {@code ROLE_}
	 * @param repeatedFilters filters that run twice or for requests of other chains because they are beans
	 * @param securedMethods bean methods guarded by method security annotations
	 * @param endpoints controller methods and Actuator endpoints with the rule that applies to them
	 */
	public record SecurityFilterChainsReport(List<SecurityFilterChainDescription> chains,
			List<ShadowedSecurityFilterChain> shadowed, List<ShadowedAuthorizationRule> shadowedRules,
			List<UnhandledEndpoint> unhandledEndpoints, List<MissingCsrfProtection> missingCsrfProtection, List<UnsafeCors> unsafeCors,
			List<MissingFrameOptions> missingFrameOptions, List<SessionFixation> sessionFixations, List<OpenWriteEndpoint> openWriteEndpoints, List<OpenActuatorEndpoint> openActuatorEndpoints,
			List<OpenH2Console> openH2Consoles, @Nullable HiddenErrors hiddenErrors,
			List<WeakPasswordEncoder> weakPasswordEncoders, List<UncheckedAudience> uncheckedAudiences,
			List<MixedRolePrefix> mixedRolePrefixes, List<RepeatedFilter> repeatedFilters,
			List<SecuredMethodDescription> securedMethods, List<EndpointDescription> endpoints) {
	}

}
