package io.github.nyszyedel.securityinspector;

import java.util.List;

/**
 * Reads the security filter chains of the application: {@code SecurityFilterChain}s in servlet applications and
 * {@code SecurityWebFilterChain}s in WebFlux applications.
 */
public interface SecurityFilterChainInspector {

	/**
	 * @return all filter chains in the order Spring Security tries them; empty if Spring Security is not set up
	 */
	List<SecurityFilterChainDescription> describe();

	/**
	 * Finds the chain that handles a request and evaluates its authorization rules.
	 * <p>
	 * The request carries only method and path, so matchers that look at headers, parameters or the
	 * remote address will not match.
	 * @param method HTTP method, for example {@code GET}
	 * @param path request path without context path, for example {@code /api/orders}
	 * @param authorities authorities of the simulated user, for example {@code ROLE_ADMIN}; empty for an
	 *                    anonymous user
	 * @return the matching chain and the authorization decision
	 */
	SecurityRequestSimulation simulate(String method, String path, List<String> authorities);

	/**
	 * Finds out whether a page from another origin can send a request with JavaScript. If the browser would ask
	 * with an {@code OPTIONS} request first, this preflight is simulated.
	 * @param origin origin of the page, for example {@code https://shop.example.com}
	 * @param method HTTP method, for example {@code DELETE}
	 * @param path request path without context path
	 * @param headers headers the page sets, for example {@code Authorization}, or {@code Content-Type} for JSON
	 * @return whether CORS allows the request, and why
	 */
	CorsSimulation simulateCors(String origin, String method, String path, List<String> headers);

	/**
	 * Finds request patterns of chains that never receive requests because an earlier chain matches them first,
	 * for example {@code /api/admin/**} registered after {@code /api/**}.
	 * <p>
	 * Each path pattern is checked with sample requests, so only chains matched by path patterns are covered.
	 * @return shadowed patterns in chain order; empty if every chain can be reached
	 */
	List<ShadowedSecurityFilterChain> shadowedChains();

	/**
	 * Finds authorization rules that never apply because an earlier rule of the same chain matches their requests
	 * first, for example {@code requestMatchers("/api/admin/**").hasRole("ADMIN")} after
	 * {@code requestMatchers("/api/**").authenticated()}. Rules that require the same as the earlier one are left out.
	 * Rules for requests that the chain does not handle are found as well, for example {@code /admin/**} in a chain
	 * with {@code securityMatcher("/api/**")}.
	 * <p>
	 * Like {@link #shadowedChains()} this covers path patterns.
	 * @return shadowed patterns in the order of the chains and rules; empty if every rule can apply
	 */
	List<ShadowedAuthorizationRule> shadowedRules();

	/**
	 * Finds chains that accept the session of a logged-in user but do not check CSRF tokens. The login may be in
	 * another chain, because the chains share the session. Stateless chains and chains without rules that need a
	 * login are left out.
	 * @return unprotected chains in the order they are tried; empty if every chain is safe
	 */
	List<MissingCsrfProtection> missingCsrfProtection();

	/**
	 * Finds chains that accept the session of a logged-in user for endpoints whose CORS configuration allows every
	 * origin together with credentials. Endpoints that anonymous users can call are left out.
	 * @return one entry for each unsafe chain; empty if no chain is unsafe
	 */
	List<UnsafeCors> unsafeCors();

	/**
	 * Finds chains that accept the session of a logged-in user but let every website show their pages in a frame. Chains
	 * without rules that need a login are left out, and so are chains with a header writer of the application, because it
	 * may write the header.
	 * @return unprotected chains in the order they are tried; empty if every chain is safe
	 */
	List<MissingFrameOptions> missingFrameOptions();

	/**
	 * Finds chains that keep the session id when a user logs in. WebFlux always changes the id. Chains with a session
	 * strategy of the application are left out, because it may change the id.
	 * @return unprotected chains in the order they are tried; empty if every chain is safe
	 */
	default List<SessionFixation> sessionFixations() {
		return List.of();
	}

	/**
	 * Finds endpoints that no chain handles, for example {@code /reports} if the only chain has
	 * {@code securityMatcher("/api/**")}. Endpoints that a method security annotation protects are left out, and so are
	 * those that {@code WebSecurityCustomizer#ignoring()} excludes on purpose.
	 * @return unhandled endpoints sorted by path pattern; empty if every endpoint has a chain
	 */
	List<UnhandledEndpoint> unhandledEndpoints();

	/**
	 * Finds endpoints for {@code PUT}, {@code PATCH} and {@code DELETE} that anonymous users can call. Endpoints whose rule
	 * names the method or the exact path are left out, because they are open on purpose. So are Actuator endpoints and
	 * those without a chain, see {@link #openActuatorEndpoints()} and {@link #unhandledEndpoints()}.
	 * @return open endpoints sorted by path pattern; empty if nobody can change data by accident
	 */
	List<OpenWriteEndpoint> openWriteEndpoints();

	/**
	 * Finds Actuator endpoints that hand out secrets or change the application, such as {@code heapdump}, and that
	 * anonymous users can call. Endpoints that change something only count if they need no CSRF token.
	 * @return open endpoints sorted by path pattern, each operation once; empty if every sensitive endpoint is protected
	 */
	List<OpenActuatorEndpoint> openActuatorEndpoints();

	/**
	 * Finds the web console of the H2 database if anonymous users can open it. It is a servlet of its own, so
	 * {@link #endpoints()} does not list it.
	 * @return the open console; empty if it is protected, turned off or the application runs on WebFlux
	 */
	List<OpenH2Console> openH2Consoles();

	/**
	 * Finds {@code PasswordEncoder} beans that store new passwords as plain text, with a fast hash such as MD5 or
	 * SHA-256, or with BCrypt below its default strength. Encoders that are not beans are not found.
	 * @return weak encoders; empty if every encoder protects the passwords
	 */
	List<WeakPasswordEncoder> weakPasswordEncoders();

	/**
	 * Finds JWT decoders that accept tokens issued for other applications: the one of Spring Boot if
	 * {@code spring.security.oauth2.resourceserver.jwt.audiences} is not set, and decoders of the application whose
	 * validators check something else. Validators written by the application are trusted to check the audience.
	 * @return the decoders; empty if the audience is checked or the application uses no JWT
	 */
	List<UncheckedAudience> uncheckedAudiences();

	/**
	 * Finds roles that are checked with the prefix {@code ROLE_} in one rule or annotation and without it in another,
	 * for example with {@code hasRole("ADMIN")} and {@code hasAuthority("ADMIN")}. Checks that accept both are left out,
	 * and so are applications that change the prefix with {@code GrantedAuthorityDefaults}.
	 * @return one entry for each role, sorted by name; empty if every role is checked in one way
	 */
	List<MixedRolePrefix> mixedRolePrefixes();

	/**
	 * Finds filters of the application that are part of a filter chain and also a bean, so that they run twice or for
	 * requests of other chains. A {@code OncePerRequestFilter} that is part of every chain is left out, and so are
	 * filters with a {@code FilterRegistrationBean}.
	 * @return one entry for each filter; empty if every filter only runs where it should
	 */
	List<RepeatedFilter> repeatedFilters();

	/**
	 * Checks whether anonymous users see the real errors of open endpoints. WebFlux applications have no such
	 * problem, because they do not forward failed requests.
	 * @return the chain that denies the error page, or {@code null} if errors are visible or no endpoint is open
	 */
	HiddenErrors hiddenErrors();

	/**
	 * Finds bean methods guarded by {@code @PreAuthorize}, {@code @PostAuthorize}, {@code @PreFilter},
	 * {@code @PostFilter}, {@code @Secured}, {@code @RolesAllowed}, {@code @PermitAll} or {@code @DenyAll}.
	 * <p>
	 * Beans are inspected by type without creating them. Spring's own beans are skipped.
	 * @return secured methods sorted by bean name and method
	 */
	List<SecuredMethodDescription> securedMethods();

	/**
	 * Lists the controller methods and Actuator endpoints with the authorization rule that applies to them, and
	 * whether an anonymous user can call them.
	 * <p>
	 * Each endpoint is checked with a sample path that has {@code x} for every path variable, so rules that expect
	 * a certain value there, such as {@code /orders/{id:[0-9]+}}, are not found. Functional endpoints and static
	 * resources are not listed.
	 * @return endpoints sorted by path pattern
	 */
	List<EndpointDescription> endpoints();

}
