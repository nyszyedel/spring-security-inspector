package io.github.nyszyedel.securityinspector.app;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
		properties = "management.endpoints.web.exposure.include=securityfilterchains,securityinspector")
class SecurityFilterChainsEndpointHttpTests {

	private static final HttpClient client = HttpClient.newHttpClient();

	@LocalServerPort
	private int port;

	@Test
	void listsChains() throws Exception {
		String body = get("/actuator/securityfilterchains");

		assertThat(body).contains("\"beanName\":\"apiChain\"").contains("\"beanName\":\"defaultChain\"");
	}

	@Test
	void simulatesRequestFromPathAndQueryParameters() throws Exception {
		String body = get("/actuator/securityfilterchains/api/admin/users?method=delete&roles=USER");

		assertThat(body).contains("\"method\":\"DELETE\"")
			.contains("\"path\":\"/api/admin/users\"")
			.contains("\"authorities\":[\"ROLE_USER\"]")
			.contains("\"beanName\":\"apiChain\"")
			.contains("\"granted\":false");
	}

	@Test
	void simulatesAnonymousGetWithoutQueryParameters() throws Exception {
		String body = get("/actuator/securityfilterchains/api/products");

		assertThat(body).contains("\"method\":\"GET\"")
			.contains("\"authorities\":[]")
			.contains("\"granted\":true");
	}

	@Test
	void servesWebPage() throws Exception {
		HttpResponse<String> response = client.send(
				HttpRequest.newBuilder(URI.create("http://localhost:" + this.port + "/actuator/securityinspector"))
					.header("Accept", "text/html")
					.build(),
				HttpResponse.BodyHandlers.ofString());

		assertThat(response.statusCode()).isEqualTo(200);
		assertThat(response.headers().firstValue("Content-Type")).hasValueSatisfying(
				(contentType) -> assertThat(contentType).startsWith("text/html"));
		assertThat(response.body()).contains("<title>Spring Security Inspector</title>")
			.contains("const endpoint = 'securityfilterchains';");
	}

	private String get(String path) throws Exception {
		HttpResponse<String> response = client.send(
				HttpRequest.newBuilder(URI.create("http://localhost:" + this.port + path)).build(),
				HttpResponse.BodyHandlers.ofString());
		assertThat(response.statusCode()).isEqualTo(200);
		return response.body();
	}

}
