package io.github.nyszyedel.securityinspector.errors;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import io.github.nyszyedel.securityinspector.AuthorizationRuleDescription;
import io.github.nyszyedel.securityinspector.HiddenErrors;
import io.github.nyszyedel.securityinspector.SecurityFilterChainInspector;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class HiddenErrorsTests {

	@Autowired
	private SecurityFilterChainInspector inspector;

	@LocalServerPort
	private int port;

	@Test
	void findsErrorPageThatNeedsALogin() throws Exception {
		assertThat(status("/public/broken")).isEqualTo(403);
		assertThat(status("/public/unknown")).isEqualTo(403);

		assertThat(this.inspector.hiddenErrors()).isEqualTo(new HiddenErrors("/error", "apiChain", 0,
				new AuthorizationRuleDescription("any request", "authenticated"), "GET /public/broken"));
		assertThatExceptionOfType(AssertionError.class)
			.isThrownBy(() -> assertThat(this.inspector).showsErrorsOfOpenEndpoints())
			.withMessageContaining("apiChain' denies the error page /error to anonymous users (authenticated)");
	}

	private int status(String path) throws Exception {
		return HttpClient.newHttpClient()
			.send(HttpRequest.newBuilder(URI.create("http://localhost:" + this.port + path)).build(),
					HttpResponse.BodyHandlers.discarding())
			.statusCode();
	}

}
