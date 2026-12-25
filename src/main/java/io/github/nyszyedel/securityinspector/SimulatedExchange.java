package io.github.nyszyedel.securityinspector;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.server.RequestPath;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.server.ServerWebExchange;

/**
 * Creates a minimal {@link ServerWebExchange} that carries only what exchange matchers need: method, path and
 * attributes. Methods returning a {@link Mono} or {@link Flux} return an empty one, every other method its type's
 * default value.
 */
final class SimulatedExchange {

	private SimulatedExchange() {
	}

	static ServerWebExchange create(String method, String path) {
		return create(method, path, Map.of());
	}

	static ServerWebExchange create(String method, String path, Map<String, String> headerValues) {
		HttpHeaders headers = new HttpHeaders();
		headerValues.forEach(headers::set);
		URI uri = URI.create("http://localhost" + path);
		HttpMethod httpMethod = HttpMethod.valueOf(method);
		RequestPath requestPath = RequestPath.parse(uri.getRawPath(), "");
		Map<String, Object> requestAttributes = new ConcurrentHashMap<>();
		ServerHttpRequest request = proxy(ServerHttpRequest.class, method + " " + path, (invoked) -> switch (invoked) {
			case "getMethod" -> httpMethod;
			case "getURI" -> uri;
			case "getPath" -> requestPath;
			case "getHeaders" -> headers;
			case "getQueryParams", "getCookies" -> new LinkedMultiValueMap<>();
			case "getId" -> "simulation";
			case "getAttributes" -> requestAttributes;
			default -> null;
		});
		Map<String, Object> exchangeAttributes = new ConcurrentHashMap<>();
		return proxy(ServerWebExchange.class, method + " " + path, (invoked) -> switch (invoked) {
			case "getRequest" -> request;
			case "getAttributes" -> exchangeAttributes;
			default -> null;
		});
	}

	private static <T> T proxy(Class<T> type, String description, Answers answers) {
		InvocationHandler handler = (proxy, invoked, args) -> {
			Object answer = answers.answer(invoked.getName());
			if (answer != null) {
				return answer;
			}
			return switch (invoked.getName()) {
				case "toString" -> description;
				case "hashCode" -> System.identityHashCode(proxy);
				case "equals" -> proxy == args[0];
				default -> fallback(proxy, invoked, args);
			};
		};
		return type.cast(Proxy.newProxyInstance(SimulatedExchange.class.getClassLoader(), new Class<?>[] { type },
				handler));
	}

	private static Object fallback(Object proxy, Method invoked, Object[] args) throws Throwable {
		if (invoked.isDefault()) {
			return InvocationHandler.invokeDefault(proxy, invoked, args);
		}
		Class<?> type = invoked.getReturnType();
		if (type == Mono.class) {
			return Mono.empty();
		}
		if (type == Flux.class) {
			return Flux.empty();
		}
		if (type == boolean.class) {
			return false;
		}
		if (type == int.class) {
			return 0;
		}
		if (type == long.class) {
			return 0L;
		}
		return null;
	}

	@FunctionalInterface
	private interface Answers {

		Object answer(String method);

	}

}
