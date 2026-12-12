package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;

import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * Turns the path patterns of a {@link RequestMatcher} into sample requests.
 * <p>
 * Patterns are read from the {@code toString()} of {@code PathPatternRequestMatcher} and, on Spring Security 6,
 * {@code MvcRequestMatcher} and {@code AntPathRequestMatcher}, which also covers patterns combined with
 * {@code OrRequestMatcher}. Other matchers yield no patterns.
 */
final class RequestPatterns {

	private static final Pattern PATH_PATTERN = Pattern.compile("PathPattern \\[(?:([A-Z]+) )?([^\\s\\]]+)\\]");

	private static final Pattern MVC_OR_ANT_PATTERN = Pattern
		.compile("(?:Mvc|Ant) \\[pattern='([^']+)'(?:, servletPath='[^']*')?(?:, ([A-Z]+))?");

	private static final List<String> ALL_METHODS = List.of("GET", "POST", "PUT", "DELETE");

	private RequestPatterns() {
	}

	static List<RequestPattern> of(RequestMatcher matcher) {
		String description = String.valueOf(matcher);
		Map<String, RequestPattern> patterns = new LinkedHashMap<>();
		Matcher pathPattern = PATH_PATTERN.matcher(description);
		while (pathPattern.find()) {
			add(patterns, pathPattern.group(1), pathPattern.group(2));
		}
		Matcher mvcOrAnt = MVC_OR_ANT_PATTERN.matcher(description);
		while (mvcOrAnt.find()) {
			add(patterns, mvcOrAnt.group(2), mvcOrAnt.group(1));
		}
		return List.copyOf(patterns.values());
	}

	private static void add(Map<String, RequestPattern> patterns, String method, String path) {
		String label = (method != null) ? method + " " + path : path;
		List<String> methods = (method != null) ? List.of(method) : ALL_METHODS;
		patterns.putIfAbsent(label,
				new RequestPattern(label, methods, List.of(samplePath(path, "x"), samplePath(path, "x/y"))));
	}

	static String samplePath(String pattern, String anySegments) {
		return pattern.replaceAll("\\{\\*[^}]*}", anySegments)
			.replaceAll("\\{[^}]*}", "x")
			.replace("**", anySegments)
			.replace("*", "x")
			.replace("?", "x");
	}

	record RequestPattern(String label, List<String> methods, List<String> paths) {

		List<HttpServletRequest> requests(ServletContext servletContext) {
			List<HttpServletRequest> requests = new ArrayList<>();
			for (String method : this.methods) {
				for (String path : this.paths) {
					requests.add(SimulatedRequest.create(method, path, servletContext));
				}
			}
			return requests;
		}

	}

}
