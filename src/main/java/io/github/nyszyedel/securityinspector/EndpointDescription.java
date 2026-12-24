package io.github.nyszyedel.securityinspector;

import java.util.List;

/**
 * An HTTP endpoint of the application and what a request to it has to pass.
 *
 * @param method HTTP method, or {@code ANY} if every method is handled the same way
 * @param pattern path pattern, for example {@code /api/orders/{id}}
 * @param handler controller method or Actuator endpoint that handles the request
 * @param chain bean name of the filter chain that handles the request; {@code null} if no chain matches or the
 *              chain is not a bean
 * @param access what the matching authorization rule requires, for example {@code hasRole('ADMIN')};
 *               {@code unsecured} if Spring Security checks no rule for the request
 * @param annotations method security annotations of the handler that are checked
 * @param open whether an anonymous user can call the endpoint
 */
public record EndpointDescription(String method, String pattern, String handler, String chain, String access,
		List<String> annotations, boolean open) {
}
