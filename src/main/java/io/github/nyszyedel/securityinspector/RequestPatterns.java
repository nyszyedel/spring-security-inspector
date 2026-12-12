package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;

import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * Turns the path patterns of a {@link RequestMatcher} into sample requests.
 * <p>
 * Patterns are read from {@code PathPatternRequestMatcher#toString()}, which also covers patterns combined with
 * {@code OrRequestMatcher}. Other matchers yield no patterns.
 */
final class RequestPatterns {

	private static final Pattern PATH_PATTERN = Pattern.compile("PathPattern \\[(?:([A-Z]+) )?([^\\s\\]]+)\\]");

	private static final List<String> ALL_METHODS = List.of("GET", "POST", "PUT", "DELETE");

	private RequestPatterns() {
	}

	static List<RequestPattern> of(RequestMatcher matcher) {
		List<RequestPattern> patterns = new ArrayList<>();
		Matcher found = PATH_PATTERN.matcher(String.valueOf(matcher));
		while (found.find()) {
			String method = found.group(1);
			String path = found.group(2);
			String label = (method != null) ? method + " " + path : path;
			List<String> methods = (method != null) ? List.of(method) : ALL_METHODS;
			patterns.add(new RequestPattern(label, methods, List.of(samplePath(path, "x"), samplePath(path, "x/y"))));
		}
		return patterns;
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
