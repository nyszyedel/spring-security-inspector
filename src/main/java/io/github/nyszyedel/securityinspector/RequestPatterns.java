package io.github.nyszyedel.securityinspector;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;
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
		patterns.putIfAbsent(label, new RequestPattern(label, methods, samplePaths(path)));
	}

	/**
	 * Paths with letters and with digits, because an earlier pattern may accept only one of them, and the path itself
	 * for a pattern such as {@code /api/**}, which matches {@code /api} as well.
	 */
	private static List<String> samplePaths(String pattern) {
		Set<String> paths = new LinkedHashSet<>();
		String parent = pattern.replaceFirst("/(\\*\\*|\\{\\*[^}]*})$", "");
		for (String sample : List.of("x", "1")) {
			paths.add(samplePath(pattern, sample, sample));
			paths.add(samplePath(pattern, sample + "/" + sample, sample));
			if (!parent.isEmpty()) {
				paths.add(samplePath(parent, sample, sample));
			}
		}
		return List.copyOf(paths);
	}

	static String samplePath(String pattern, String anySegments) {
		return samplePath(pattern, anySegments, "x");
	}

	private static String samplePath(String pattern, String anySegments, String value) {
		return pattern.replaceAll("\\{\\*[^}]*}", anySegments)
			.replaceAll(PATH_VARIABLE, value)
			.replace("**", anySegments)
			.replace("*", value)
			.replace("?", value);
	}

	/**
	 * @param label the pattern as configured, with its HTTP method if it has one
	 * @param methods HTTP methods to try
	 * @param paths sample paths, most of which the pattern matches
	 */
	record RequestPattern(String label, List<String> methods, List<String> paths) {

		<R> List<R> requests(BiFunction<String, String, R> factory) {
			return this.methods.stream()
				.flatMap((method) -> this.paths.stream().map((path) -> factory.apply(method, path)))
				.toList();
		}

	}

}
