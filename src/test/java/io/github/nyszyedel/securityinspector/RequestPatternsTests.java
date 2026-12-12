package io.github.nyszyedel.securityinspector;

import java.util.List;

import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;

import org.springframework.security.web.util.matcher.RequestMatcher;

import static org.assertj.core.api.Assertions.assertThat;

class RequestPatternsTests {

	@Test
	void readsPathPatterns() {
		assertThat(labels("Or [PathPattern [/api/**], PathPattern [GET /products]]")).containsExactly("/api/**",
				"GET /products");
	}

	@Test
	void readsMvcAndAntPatternsOfSpringSecurity6() {
		assertThat(labels("Or [Mvc [pattern='/api/**'], Mvc [pattern='/admin/**', servletPath='/app', POST]]"))
			.containsExactly("/api/**", "POST /admin/**");
		assertThat(labels("Ant [pattern='/files/**', GET]")).containsExactly("GET /files/**");
	}

	@Test
	void readsDeferredMatcherOnce() {
		assertThat(labels("Deferred [Mvc [pattern='/public/**'], Ant [pattern='/public/**']]"))
			.containsExactly("/public/**");
	}

	@Test
	void ignoresOtherMatchers() {
		assertThat(labels("any request")).isEmpty();
	}

	private static List<String> labels(String description) {
		RequestMatcher matcher = new RequestMatcher() {

			@Override
			public boolean matches(HttpServletRequest request) {
				return false;
			}

			@Override
			public String toString() {
				return description;
			}

		};
		return RequestPatterns.of(matcher).stream().map(RequestPatterns.RequestPattern::label).toList();
	}

}
