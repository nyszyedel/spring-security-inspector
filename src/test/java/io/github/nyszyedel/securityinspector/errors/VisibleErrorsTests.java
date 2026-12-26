package io.github.nyszyedel.securityinspector.errors;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import io.github.nyszyedel.securityinspector.SecurityFilterChainInspector;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "open-error-page=true")
class VisibleErrorsTests {

	@Autowired
	private SecurityFilterChainInspector inspector;

	@LocalServerPort
	private int port;

	@Test
	void acceptsOpenErrorPage() throws Exception {
		assertThat(status("/public/broken")).isEqualTo(500);
		assertThat(status("/public/unknown")).isEqualTo(404);
		assertThat(status("/error")).isEqualTo(403);

		assertThat(this.inspector).showsErrorsOfOpenEndpoints();
	}

	private int status(String path) throws Exception {
		return HttpClient.newHttpClient()
			.send(HttpRequest.newBuilder(URI.create("http://localhost:" + this.port + path)).build(),
					HttpResponse.BodyHandlers.discarding())
			.statusCode();
	}

}
