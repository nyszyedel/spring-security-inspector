package io.github.nyszyedel.securityinspector;

import java.util.List;

/**
 * A filter chain that accepts the session of a logged-in user but lets every website show its pages in a frame, so
 * another website can trick the user into clicking on them.
 *
 * @param chain bean name of the filter chain, or {@code null} if the chain is not a bean
 * @param order position of the chain in the proxy
 * @param chainMatcher description of the request matcher that selects the chain
 */
public record MissingFrameOptions(String chain, int order, String chainMatcher) {

	static MissingFrameOptions of(SecurityFilterChainDescription chain) {
		return new MissingFrameOptions(chain.beanName(), chain.order(), chain.requestMatcher());
	}

	/**
	 * @param headerWriters header writers of the chain
	 * @return whether none of them can forbid frames
	 */
	static boolean allowsFrames(List<?> headerWriters) {
		return headerWriters.stream().noneMatch(MissingFrameOptions::mayForbidFrames);
	}

	private static boolean mayForbidFrames(Object writer) {
		String name = writer.getClass().getSimpleName();
		if (name.startsWith("ContentSecurityPolicy")) {
			return Boolean.FALSE.equals(PrivateFields.read(writer, "reportOnly"))
					&& String.valueOf(PrivateFields.read(writer, "policyDirectives")).contains("frame-ancestors");
		}
		// These can write any header, and so can the writers of the application.
		return name.startsWith("XFrameOptions") || name.startsWith("Static") || name.startsWith("Delegating")
				|| name.startsWith("Composite") || !writer.getClass().getName().startsWith("org.springframework.security.");
	}

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		return ("%s for %s accepts the session of a logged-in user but lets every website show its pages in a frame, so "
				+ "an attacker can trick users into clicking on them. Replace frameOptions.disable() with sameOrigin(), or "
				+ "list the websites you trust in a Content-Security-Policy with frame-ancestors.")
			.formatted((this.chain != null) ? "SecurityFilterChain '" + this.chain + "'" : "Chain " + this.order,
					this.chainMatcher);
	}

}
