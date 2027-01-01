package io.github.nyszyedel.securityinspector;

import java.util.List;
import java.util.Locale;
import java.util.function.Function;

/**
 * The kinds of problems the inspector finds in the security setup of an application.
 */
public enum SecurityProblem {

	/** See {@link SecurityFilterChainInspector#shadowedChains()}. */
	SHADOWED_CHAINS((inspector) -> inspector.shadowedChains()
		.stream()
		.map(ShadowedSecurityFilterChain::message)
		.toList()),

	/** See {@link SecurityFilterChainInspector#shadowedRules()}. */
	SHADOWED_RULES((inspector) -> inspector.shadowedRules().stream().map(ShadowedAuthorizationRule::message).toList()),

	/** See {@link SecurityFilterChainInspector#unhandledEndpoints()}. */
	UNHANDLED_ENDPOINTS((inspector) -> {
		List<UnhandledEndpoint> unhandled = inspector.unhandledEndpoints();
		return unhandled.isEmpty() ? List.of() : List.of(UnhandledEndpoint.message(unhandled));
	}),

	/** See {@link SecurityFilterChainInspector#missingCsrfProtection()}. */
	MISSING_CSRF((inspector) -> inspector.missingCsrfProtection()
		.stream()
		.map(MissingCsrfProtection::message)
		.toList()),

	/** See {@link SecurityFilterChainInspector#unsafeCors()}. */
	UNSAFE_CORS((inspector) -> inspector.unsafeCors().stream().map(UnsafeCors::message).toList()),

	/** See {@link SecurityFilterChainInspector#missingFrameOptions()}. */
	MISSING_FRAME_OPTIONS((inspector) -> inspector.missingFrameOptions()
		.stream()
		.map(MissingFrameOptions::message)
		.toList()),

	/** See {@link SecurityFilterChainInspector#openWriteEndpoints()}. */
	OPEN_WRITE_ENDPOINTS((inspector) -> {
		List<OpenWriteEndpoint> open = inspector.openWriteEndpoints();
		return open.isEmpty() ? List.of() : List.of(OpenWriteEndpoint.message(open));
	}),

	/** See {@link SecurityFilterChainInspector#sessionFixations()}. */
	SESSION_FIXATION((inspector) -> inspector.sessionFixations().stream().map(SessionFixation::message).toList()),

	/** See {@link SecurityFilterChainInspector#openActuatorEndpoints()}. */
	OPEN_ACTUATOR((inspector) -> {
		List<OpenActuatorEndpoint> open = inspector.openActuatorEndpoints();
		return open.isEmpty() ? List.of() : List.of(OpenActuatorEndpoint.message(open));
	}),

	/** See {@link SecurityFilterChainInspector#openH2Consoles()}. */
	OPEN_H2_CONSOLE((inspector) -> inspector.openH2Consoles().stream().map(OpenH2Console::message).toList()),

	/** See {@link SecurityFilterChainInspector#hiddenErrors()}. */
	HIDDEN_ERRORS((inspector) -> {
		HiddenErrors hidden = inspector.hiddenErrors();
		return (hidden != null) ? List.of(hidden.message()) : List.of();
	}),

	/** See {@link SecurityFilterChainInspector#weakPasswordEncoders()}. */
	WEAK_PASSWORDS((inspector) -> inspector.weakPasswordEncoders()
		.stream()
		.map(WeakPasswordEncoder::message)
		.toList()),

	/** See {@link SecurityFilterChainInspector#uncheckedAudiences()}. */
	UNCHECKED_AUDIENCE((inspector) -> inspector.uncheckedAudiences()
		.stream()
		.map(UncheckedAudience::message)
		.toList()),

	/** See {@link SecurityFilterChainInspector#mixedRolePrefixes()}. */
	MIXED_ROLE_PREFIX((inspector) -> inspector.mixedRolePrefixes().stream().map(MixedRolePrefix::message).toList()),

	/** See {@link SecurityFilterChainInspector#repeatedFilters()}. */
	REPEATED_FILTER((inspector) -> inspector.repeatedFilters().stream().map(RepeatedFilter::message).toList()),

	/** Annotations of {@link SecurityFilterChainInspector#securedMethods()} that are not checked. */
	IGNORED_METHOD_SECURITY(IgnoredMethodSecurity::messages);

	private final Function<SecurityFilterChainInspector, List<String>> check;

	SecurityProblem(Function<SecurityFilterChainInspector, List<String>> check) {
		this.check = check;
	}

	/**
	 * @param inspector inspector of the application
	 * @return one message for each problem of this kind, with the way to fix it; empty if there is none
	 */
	public List<String> find(SecurityFilterChainInspector inspector) {
		return this.check.apply(inspector);
	}

	/**
	 * @return the property that turns this check off, for example {@code security-inspector.warn-shadowed-chains}
	 */
	public String property() {
		return "security-inspector.warn-" + name().toLowerCase(Locale.ROOT).replace('_', '-');
	}

}
