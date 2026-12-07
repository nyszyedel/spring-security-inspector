package io.github.nyszyedel.securityinspector;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;

import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.web.annotation.WebEndpoint;

/**
 * Actuator endpoint {@code /actuator/securityinspector} that serves a web page to browse the filter chains and
 * simulate requests. The page reads its data from {@link SecurityFilterChainsEndpoint}, so both endpoints have to
 * be exposed.
 */
@WebEndpoint(id = "securityinspector")
public class SecurityInspectorUiEndpoint {

	private static final String PAGE = "inspector.html";

	private final String html = readPage();

	@ReadOperation(produces = "text/html;charset=UTF-8")
	public String page() {
		return this.html;
	}

	private static String readPage() {
		try (InputStream page = SecurityInspectorUiEndpoint.class.getResourceAsStream(PAGE)) {
			if (page == null) {
				throw new IllegalStateException("Missing " + PAGE);
			}
			return new String(page.readAllBytes(), StandardCharsets.UTF_8);
		}
		catch (IOException ex) {
			throw new UncheckedIOException(ex);
		}
	}

}
