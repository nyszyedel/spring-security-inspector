package io.github.nyszyedel.securityinspector;

import java.util.List;

import org.junit.jupiter.api.Test;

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
		return RequestPatterns.of(description).stream().map(RequestPatterns.RequestPattern::label).toList();
	}

}
