package io.github.nyszyedel.securityinspector.reactive.app;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
		properties = { "spring.main.web-application-type=reactive", "spring.security.user.password=test",
				"management.endpoints.web.exposure.include=securityfilterchains,securityinspector,env" })
class ReactiveEndpointHttpTests {

	private static final HttpClient client = HttpClient.newHttpClient();

	@LocalServerPort
	private int port;

	@Test
	void listsChains() throws Exception {
		String body = get("/actuator/securityfilterchains");

		assertThat(body).contains("\"beanName\":\"apiChain\"")
			.contains("\"beanName\":\"defaultChain\"")
			.contains("\"requestMatcher\":\"PathPattern [/api/**]\"")
			.contains("\"pattern\":\"/actuator/securityfilterchains\"")
			.contains("\"pattern\":\"/api/admin/users/{id}\"");
	}

	@Test
	void findsOpenActuatorEndpoints() throws Exception {
		assertThat(get("/actuator/securityfilterchains")).contains(
				"\"openActuatorEndpoints\":[{\"endpoint\":\"GET /actuator/env\",\"risk\":\"shows the configuration\"}]");
	}

	@Test
	void simulatesRequest() throws Exception {
		String body = get("/actuator/securityfilterchains/api/admin/users?method=delete&roles=USER");

		assertThat(body).contains("\"method\":\"DELETE\"")
			.contains("\"beanName\":\"apiChain\"")
			.contains("\"granted\":false");
	}

	@Test
	void servesWebPage() throws Exception {
		assertThat(get("/actuator/securityinspector")).contains("<title>Spring Security Inspector</title>");
	}

	private String get(String path) throws Exception {
		HttpResponse<String> response = client.send(
				HttpRequest.newBuilder(URI.create("http://localhost:" + this.port + path)).build(),
				HttpResponse.BodyHandlers.ofString());
		assertThat(response.statusCode()).isEqualTo(200);
		return response.body();
	}

}
