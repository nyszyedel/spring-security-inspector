package io.github.nyszyedel.securityinspector;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Turns the path patterns of a request matcher into sample requests.
 * <p>
 * Patterns are read from the {@code toString()} of {@code PathPatternRequestMatcher} and, on Spring Security 6,
 * {@code MvcRequestMatcher} and {@code AntPathRequestMatcher}, which also covers patterns combined with
 * {@code OrRequestMatcher}. Other matchers yield no patterns.
 */
final class RequestPatterns {

	private static final Pattern PATH_PATTERN = Pattern.compile("PathPattern \\[(?:([A-Z]+) )?([^\\s\\]]+)\\]");

	private static final Pattern MVC_OR_ANT_PATTERN = Pattern
		.compile("(?:Mvc|Ant) \\[pattern='([^']+)'(?:, servletPath='[^']*')?(?:, ([A-Z]+))?");

	/**
	 * A path variable, whose regular expression may contain braces itself, for example <code>{code:[a-z]{3}}</code>.
	 */
	private static final String PATH_VARIABLE = "\\{(?:[^{}]|\\{[^{}]*})*}";

	static final List<String> ALL_METHODS = List.of("GET", "POST", "PUT", "DELETE");

	private RequestPatterns() {
	}

	static List<RequestPattern> of(String description) {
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
			.replaceAll(PATH_VARIABLE, "x")
			.replace("**", anySegments)
			.replace("*", "x")
			.replace("?", "x");
	}

	/**
	 * @param label the pattern as configured, with its HTTP method if it has one
	 * @param methods HTTP methods to try
	 * @param paths sample paths that the pattern matches
	 */
	record RequestPattern(String label, List<String> methods, List<String> paths) {
	}

}
