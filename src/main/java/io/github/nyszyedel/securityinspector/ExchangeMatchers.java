package io.github.nyszyedel.securityinspector;

import java.util.List;
import java.util.stream.Collectors;

import org.springframework.http.HttpMethod;
import org.springframework.security.web.server.util.matcher.AndServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.NegatedServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.OrServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.PathPatternParserServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatchers;
import org.springframework.web.util.pattern.PathPattern;

/**
 * Describes {@link ServerWebExchangeMatcher}s the same way the servlet stack describes its request matchers, for
 * example {@code PathPattern [GET /api/products]}.
 */
final class ExchangeMatchers {

	private static final Class<?> ANY_EXCHANGE = ServerWebExchangeMatchers.anyExchange().getClass();

	private ExchangeMatchers() {
	}

	static String describe(Object matcher) {
		if (matcher == null) {
			return "null";
		}
		if (matcher.getClass() == ANY_EXCHANGE) {
			return "any request";
		}
		if (matcher instanceof PathPatternParserServerWebExchangeMatcher
				&& PrivateFields.read(matcher, "pattern") instanceof PathPattern pattern) {
			Object method = PrivateFields.read(matcher, "method");
			return "PathPattern [" + ((method instanceof HttpMethod httpMethod) ? httpMethod.name() + " " : "")
					+ pattern.getPatternString() + "]";
		}
		if (matcher instanceof OrServerWebExchangeMatcher) {
			return combined("Or", PrivateFields.read(matcher, "matchers"));
		}
		if (matcher instanceof AndServerWebExchangeMatcher) {
			return combined("And", PrivateFields.read(matcher, "matchers"));
		}
		if (matcher instanceof NegatedServerWebExchangeMatcher) {
			return "Not [" + describe(PrivateFields.read(matcher, "matcher")) + "]";
		}
		return String.valueOf(matcher);
	}

	private static String combined(String operator, Object matchers) {
		if (!(matchers instanceof List<?> list)) {
			return operator;
		}
		if (list.size() == 1) {
			return describe(list.get(0));
		}
		return list.stream().map(ExchangeMatchers::describe).collect(Collectors.joining(", ", operator + " [", "]"));
	}

}
