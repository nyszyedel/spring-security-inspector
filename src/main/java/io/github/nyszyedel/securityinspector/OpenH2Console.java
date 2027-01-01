package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.springframework.boot.web.servlet.ServletRegistrationBean;

/**
 * The web console of the H2 database, if anonymous users get through to it.
 *
 * @param path URL mapping of the console, for example {@code /h2-console/*}
 */
public record OpenH2Console(String path) {

	/**
	 * @param servlets registered servlets by bean name
	 */
	static List<OpenH2Console> find(SecurityFilterChainInspector inspector,
			Map<String, ? extends ServletRegistrationBean<?>> servlets) {
		List<OpenH2Console> open = new ArrayList<>();
		new TreeMap<>(servlets).values()
			.stream()
			.filter(OpenH2Console::isConsole)
			.flatMap((registration) -> registration.getUrlMappings().stream())
			.filter((path) -> isOpen(inspector, path))
			.forEach((path) -> open.add(new OpenH2Console(path)));
		return open;
	}

	private static boolean isConsole(ServletRegistrationBean<?> registration) {
		Object servlet = PrivateFields.read(registration, "servlet");
		return servlet != null && servlet.getClass().getName().startsWith("org.h2.server.web.");
	}

	private static boolean isOpen(SecurityFilterChainInspector inspector, String path) {
		String login = path.endsWith("/*") ? path.substring(0, path.length() - 1) + "login.do" : path;
		return !Boolean.FALSE.equals(inspector.simulate("GET", login, List.of()).granted());
	}

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		return ("Anonymous users can open the H2 console at %s. Whoever knows the database login can run any SQL there, and "
				+ "with it code on the server. H2 only answers localhost by default, but behind a reverse proxy on the same "
				+ "machine every request comes from there. Set spring.h2.console.enabled=false outside of development, or "
				+ "require a role for PathRequest.toH2Console().")
			.formatted(this.path);
	}

}
