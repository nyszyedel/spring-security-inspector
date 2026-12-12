package io.github.nyszyedel.securityinspector;

import org.springframework.http.HttpMethod;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

/**
 * Path pattern matchers built the same way on Spring Security 6.5 and 7.
 */
public final class TestMatchers {

	private TestMatchers() {
	}

	public static PathPatternRequestMatcher pathPattern(String pattern) {
		return PathPatternRequestMatcher.withDefaults().matcher(pattern);
	}

	public static PathPatternRequestMatcher pathPattern(HttpMethod method, String pattern) {
		return PathPatternRequestMatcher.withDefaults().matcher(method, pattern);
	}

}
