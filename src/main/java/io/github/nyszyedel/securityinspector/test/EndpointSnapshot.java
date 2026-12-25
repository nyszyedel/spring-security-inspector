package io.github.nyszyedel.securityinspector.test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import io.github.nyszyedel.securityinspector.EndpointDescription;

/**
 * A text file with one line for each endpoint and what it requires, made to be committed and reviewed.
 */
final class EndpointSnapshot {

	static final String UPDATE_PROPERTY = "security-inspector.update-snapshot";

	private static final List<String> HEADER = List.of("# What a request to each endpoint has to pass.",
			"# After an intended change run the tests with -D" + UPDATE_PROPERTY + "=true and review the difference.");

	/**
	 * Lambda names and hash codes, which differ between two runs.
	 */
	private static final Pattern UNSTABLE = Pattern.compile("\\$\\$Lambda[^ ]*|(?<=[\\w$])@[0-9a-f]+\\b");

	private final Path file;

	private final List<String> lines;

	EndpointSnapshot(Path file, List<EndpointDescription> endpoints) {
		this.file = file;
		this.lines = endpoints.stream().map(EndpointSnapshot::line).distinct().toList();
	}

	boolean isMissing() {
		return !Files.exists(this.file);
	}

	void write() {
		try {
			if (this.file.getParent() != null) {
				Files.createDirectories(this.file.getParent());
			}
			List<String> content = new ArrayList<>(HEADER);
			content.addAll(this.lines);
			Files.writeString(this.file, String.join("\n", content) + "\n");
		}
		catch (IOException ex) {
			throw new UncheckedIOException(ex);
		}
	}

	/**
	 * Returns the differences to the file, {@code -} for lines that are gone and {@code +} for new ones.
	 */
	List<String> differences() {
		List<String> approved = read();
		List<String> differences = new ArrayList<>();
		approved.stream()
			.filter((line) -> !this.lines.contains(line))
			.forEach((line) -> differences.add("- " + line));
		this.lines.stream()
			.filter((line) -> !approved.contains(line))
			.forEach((line) -> differences.add("+ " + line));
		differences.sort((left, right) -> pattern(left).compareTo(pattern(right)));
		return differences;
	}

	private List<String> read() {
		try {
			return Files.readAllLines(this.file)
				.stream()
				.map(String::strip)
				.filter((line) -> !line.isEmpty() && !line.startsWith("#"))
				.toList();
		}
		catch (IOException ex) {
			throw new UncheckedIOException(ex);
		}
	}

	private static String pattern(String difference) {
		String[] parts = difference.split(" ", 4);
		return (parts.length > 2) ? parts[2] : "";
	}

	private static String line(EndpointDescription endpoint) {
		StringBuilder line = new StringBuilder();
		line.append(endpoint.method()).append(' ').append(endpoint.pattern()).append(" -> ").append(endpoint.access());
		endpoint.annotations().forEach((annotation) -> line.append(" + ").append(annotation));
		if (endpoint.open()) {
			line.append(" [open]");
		}
		return UNSTABLE.matcher(line).replaceAll("").replaceAll("\\s+", " ");
	}

}
