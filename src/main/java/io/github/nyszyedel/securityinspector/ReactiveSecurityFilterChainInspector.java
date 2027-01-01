package io.github.nyszyedel.securityinspector;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import reactor.core.publisher.Mono;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.authorization.ReactiveAuthorizationManager;
import org.springframework.security.web.server.MatcherSecurityWebFilterChain;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.WebFilterChainProxy;
import org.springframework.security.web.server.authentication.AuthenticationWebFilter;
import org.springframework.security.web.server.authorization.AuthorizationWebFilter;
import org.springframework.security.web.server.context.ReactorContextWebFilter;
import org.springframework.security.web.server.context.WebSessionServerSecurityContextRepository;
import org.springframework.security.web.server.csrf.CsrfWebFilter;
import org.springframework.security.web.server.header.CompositeServerHttpHeadersWriter;
import org.springframework.security.web.server.header.HttpHeaderWriterWebFilter;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher;
import org.springframework.util.ClassUtils;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.reactive.CorsConfigurationSource;
import org.springframework.web.cors.reactive.CorsWebFilter;
import org.springframework.web.cors.reactive.PreFlightRequestWebFilter;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;

/**
 * {@link SecurityFilterChainInspector} for WebFlux applications. Reads the filter chains of the application's
 * {@link WebFilterChainProxy}.
 * <p>
 * The proxy is looked up on every call, so the inspector can be created before Spring Security has built its
 * filter chains. Matchers and authorization managers are reactive; the inspector waits for their result, so do
 * not call it on a non-blocking thread.
 */
public class ReactiveSecurityFilterChainInspector implements SecurityFilterChainInspector {

	private static final Duration TIMEOUT = Duration.ofSeconds(5);

	private static final String LEFT_TO_WEBFLUX = "Spring Security leaves CORS to Spring WebFlux, for example to @CrossOrigin.";

	private static final boolean HANDLER_MAPPINGS_PRESENT = ClassUtils.isPresent(
			"org.springframework.web.reactive.result.method.RequestMappingInfoHandlerMapping",
			ReactiveSecurityFilterChainInspector.class.getClassLoader());

	private final ListableBeanFactory beanFactory;

	public ReactiveSecurityFilterChainInspector(ListableBeanFactory beanFactory) {
		this.beanFactory = beanFactory;
	}

	@Override
	public List<SecurityFilterChainDescription> describe() {
		List<SecurityWebFilterChain> chains = filterChains();
		Map<String, SecurityWebFilterChain> chainBeans = chainBeans();
		List<SecurityFilterChainDescription> descriptions = new ArrayList<>(chains.size());
		for (int i = 0; i < chains.size(); i++) {
			descriptions.add(describe(i, chains.get(i), chainBeans));
		}
		return descriptions;
	}

	@Override
	public SecurityRequestSimulation simulate(String method, String path, List<String> authorities) {
		ServerWebExchange exchange = SimulatedExchange.create(method, path);
		List<SecurityWebFilterChain> chains = filterChains();
		for (int i = 0; i < chains.size(); i++) {
			SecurityWebFilterChain chain = chains.get(i);
			if (matches(chain, exchange)) {
				AuthorizationResult result = authorize(chain, exchange, authorities);
				return new SecurityRequestSimulation(method, path, authorities, describe(i, chain, chainBeans()),
						matchingRule(chain, exchange), (result != null) ? result.isGranted() : null,
						(result != null) ? result.toString() : null)
					.withCsrfTokenRequired(requiresCsrfToken(chain, exchange));
			}
		}
		return new SecurityRequestSimulation(method, path, authorities, null, null, null, null);
	}

	/**
	 * Configurations of Spring WebFlux itself, such as {@code @CrossOrigin}, cannot be read. The result is unknown if
	 * they decide.
	 */
	@Override
	public CorsSimulation simulateCors(String origin, String method, String path, List<String> headers) {
		CorsRequest cors = new CorsRequest(origin, method, path, headers);
		ServerWebExchange first = SimulatedExchange.create(cors.firstMethod(), path, cors.preflightHeaders());
		SecurityWebFilterChain chain = filterChains().stream()
			.filter((candidate) -> matches(candidate, first))
			.findFirst()
			.orElse(null);
		List<WebFilter> filters = (chain != null) ? webFilters(chain) : List.of();
		for (WebFilter filter : filters) {
			if (filter instanceof CorsWebFilter
					&& PrivateFields.read(filter, "configSource") instanceof CorsConfigurationSource source) {
				CorsConfiguration configuration = source.getCorsConfiguration(first);
				return (configuration != null || cors.needsPreflight()) ? cors.check(configuration)
						: cors.unknown(LEFT_TO_WEBFLUX);
			}
		}
		if (this.beanFactory.getBeanNamesForType(CorsWebFilter.class).length > 0) {
			return cors.unknown("The application has a CorsWebFilter outside of Spring Security. It only answers a "
					+ "preflight if it is ordered before Spring Security.");
		}
		boolean answersPreflight = filters.stream().anyMatch(PreFlightRequestWebFilter.class::isInstance);
		if (chain != null && cors.needsPreflight() && !answersPreflight) {
			AuthorizationResult result = authorize(chain, first, List.of());
			if (result != null && !result.isGranted()) {
				return cors.blocked(CorsRequest.missingSupport(beanName(chain, chainBeans())));
			}
		}
		return cors.unknown(LEFT_TO_WEBFLUX);
	}

	@Override
	public List<ShadowedSecurityFilterChain> shadowedChains() {
		List<SecurityWebFilterChain> chains = filterChains();
		Map<String, SecurityWebFilterChain> chainBeans = chainBeans();
		List<ShadowedSecurityFilterChain> shadowed = new ArrayList<>();
		for (int i = 1; i < chains.size(); i++) {
			SecurityWebFilterChain chain = chains.get(i);
			for (RequestPatterns.RequestPattern pattern : RequestPatterns.of(requestMatcher(chain))) {
				List<ServerWebExchange> exchanges = pattern.requests(SimulatedExchange::create)
					.stream()
					.filter((exchange) -> matches(chain, exchange))
					.toList();
				for (int j = 0; j < i && !exchanges.isEmpty(); j++) {
					SecurityWebFilterChain earlier = chains.get(j);
					if (exchanges.stream().allMatch((exchange) -> matches(earlier, exchange))) {
						shadowed.add(new ShadowedSecurityFilterChain(describe(i, chain, chainBeans), pattern.label(),
								describe(j, earlier, chainBeans)));
						break;
					}
				}
			}
		}
		return shadowed;
	}

	@Override
	public List<ShadowedAuthorizationRule> shadowedRules() {
		List<SecurityWebFilterChain> chains = filterChains();
		Map<String, SecurityWebFilterChain> chainBeans = chainBeans();
		List<ShadowedAuthorizationRule> shadowed = new ArrayList<>();
		for (int i = 0; i < chains.size(); i++) {
			ReactiveAuthorizationManager<?> manager = authorizationManager(webFilters(chains.get(i)));
			if (manager != null) {
				SecurityWebFilterChain chain = chains.get(i);
				shadowed.addAll(ShadowedRules.find(
						new ShadowedRules.Chain<>(beanName(chain, chainBeans), i, requestMatcher(chain),
								(exchange) -> matches(chain, exchange), ReactiveAuthorizationRules.rules(manager)),
						SimulatedExchange::create));
			}
		}
		return shadowed;
	}

	@Override
	public List<MissingCsrfProtection> missingCsrfProtection() {
		List<List<WebFilter>> chains = filtersOfChains();
		Set<Integer> sessionChains = sessionChains(chains);
		return describe().stream()
			.filter(MissingCsrfProtection::needsLogin)
			.filter((description) -> sessionChains.contains(description.order()))
			.filter((description) -> chains.get(description.order()).stream().noneMatch(CsrfWebFilter.class::isInstance))
			.map(MissingCsrfProtection::of)
			.toList();
	}

	@Override
	public List<UnsafeCors> unsafeCors() {
		return UnsafeCors.find(this, sessionChains(filtersOfChains()));
	}

	@Override
	public List<MissingFrameOptions> missingFrameOptions() {
		List<List<WebFilter>> chains = filtersOfChains();
		Set<Integer> sessionChains = sessionChains(chains);
		return describe().stream()
			.filter(MissingCsrfProtection::needsLogin)
			.filter((description) -> sessionChains.contains(description.order()))
			.filter((description) -> MissingFrameOptions.allowsFrames(headerWriters(chains.get(description.order()))))
			.map(MissingFrameOptions::of)
			.toList();
	}

	private static List<?> headerWriters(List<WebFilter> filters) {
		for (WebFilter filter : filters) {
			if (filter instanceof HttpHeaderWriterWebFilter) {
				Object writer = PrivateFields.read(filter, "writer");
				return (writer instanceof CompositeServerHttpHeadersWriter
						&& PrivateFields.read(writer, "writers") instanceof List<?> writers) ? writers : List.of(writer);
			}
		}
		return List.of();
	}

	@Override
	public List<UnhandledEndpoint> unhandledEndpoints() {
		return UnhandledEndpoint.find(this);
	}

	@Override
	public List<OpenWriteEndpoint> openWriteEndpoints() {
		return OpenWriteEndpoint.find(this);
	}

	@Override
	public List<OpenActuatorEndpoint> openActuatorEndpoints() {
		return OpenActuatorEndpoint.find(this);
	}

	/** The console is a servlet. */
	@Override
	public List<OpenH2Console> openH2Consoles() {
		return List.of();
	}

	@Override
	public List<WeakPasswordEncoder> weakPasswordEncoders() {
		return WeakPasswordEncoder.find(this.beanFactory);
	}

	@Override
	public List<UncheckedAudience> uncheckedAudiences() {
		return UncheckedAudience.find(this.beanFactory, "ReactiveJwtDecoder");
	}

	@Override
	public List<MixedRolePrefix> mixedRolePrefixes() {
		return MixedRolePrefix.find(this, this.beanFactory);
	}

	@Override
	public List<RepeatedFilter> repeatedFilters() {
		return RepeatedFilter.find(this.beanFactory.getBeansOfType(WebFilter.class, false, false), filtersOfChains(),
				describe(), (filter) -> false);
	}

	private List<List<WebFilter>> filtersOfChains() {
		return filterChains().stream().map(ReactiveSecurityFilterChainInspector::webFilters).toList();
	}

	/**
	 * Positions of the chains that accept the session of a logged-in user. The login may be in another chain.
	 */
	private static Set<Integer> sessionChains(List<List<WebFilter>> chains) {
		boolean login = chains.stream()
			.flatMap(List::stream)
			.anyMatch((filter) -> filter instanceof AuthenticationWebFilter
					&& isSession(PrivateFields.read(filter, "securityContextRepository")));
		return IntStream.range(0, chains.size())
			.filter((i) -> login && chains.get(i)
				.stream()
				.anyMatch((filter) -> filter instanceof ReactorContextWebFilter
						&& isSession(PrivateFields.read(filter, "repository"))))
			.boxed()
			.collect(Collectors.toSet());
	}

	@Override
	public HiddenErrors hiddenErrors() {
		return null;
	}

	private static boolean isSession(Object repository) {
		return repository instanceof WebSessionServerSecurityContextRepository;
	}

	@Override
	public List<SecuredMethodDescription> securedMethods() {
		return SecuredMethods.of(this.beanFactory);
	}

	@Override
	public List<EndpointDescription> endpoints() {
		return HANDLER_MAPPINGS_PRESENT ? Endpoints.describe(ReactiveHandlerMappings.of(this.beanFactory), this) : List.of();
	}

	private List<SecurityWebFilterChain> filterChains() {
		WebFilterChainProxy proxy = this.beanFactory.getBeanProvider(WebFilterChainProxy.class).getIfAvailable();
		if (proxy == null || !(PrivateFields.read(proxy, "filters") instanceof List<?> filters)) {
			return List.of();
		}
		return filters.stream()
			.filter(SecurityWebFilterChain.class::isInstance)
			.map(SecurityWebFilterChain.class::cast)
			.toList();
	}

	private Map<String, SecurityWebFilterChain> chainBeans() {
		return this.beanFactory.getBeansOfType(SecurityWebFilterChain.class);
	}

	private static boolean matches(SecurityWebFilterChain chain, ServerWebExchange exchange) {
		return Boolean.TRUE.equals(chain.matches(exchange).block(TIMEOUT));
	}

	private static boolean requiresCsrfToken(SecurityWebFilterChain chain, ServerWebExchange exchange) {
		for (WebFilter filter : webFilters(chain)) {
			if (filter instanceof CsrfWebFilter
					&& PrivateFields.read(filter, "requireCsrfProtectionMatcher") instanceof ServerWebExchangeMatcher matcher) {
				ServerWebExchangeMatcher.MatchResult result = matcher.matches(exchange).block(TIMEOUT);
				return result != null && result.isMatch();
			}
		}
		return false;
	}

	private static SecurityFilterChainDescription describe(int order, SecurityWebFilterChain chain,
			Map<String, SecurityWebFilterChain> chainBeans) {
		List<WebFilter> filters = webFilters(chain);
		ReactiveAuthorizationManager<?> manager = authorizationManager(filters);
		return new SecurityFilterChainDescription(order, beanName(chain, chainBeans), requestMatcher(chain),
				filters.stream().map(WebFilter::getClass).map(Class::getName).toList(),
				(manager != null) ? ReactiveAuthorizationRules.of(manager) : List.of());
	}

	@SuppressWarnings("unchecked")
	private static AuthorizationResult authorize(SecurityWebFilterChain chain, ServerWebExchange exchange,
			List<String> authorities) {
		ReactiveAuthorizationManager<?> manager = authorizationManager(webFilters(chain));
		if (manager == null) {
			return null;
		}
		return ((ReactiveAuthorizationManager<ServerWebExchange>) manager)
			.authorize(Mono.just(SimulatedAuthentication.of(authorities)), exchange)
			.block(TIMEOUT);
	}

	private static AuthorizationRuleDescription matchingRule(SecurityWebFilterChain chain, ServerWebExchange exchange) {
		ReactiveAuthorizationManager<?> manager = authorizationManager(webFilters(chain));
		return (manager != null) ? ReactiveAuthorizationRules.matching(manager, exchange) : null;
	}

	private static List<WebFilter> webFilters(SecurityWebFilterChain chain) {
		List<WebFilter> filters = chain.getWebFilters().collectList().block(TIMEOUT);
		return (filters != null) ? filters : List.of();
	}

	private static ReactiveAuthorizationManager<?> authorizationManager(List<WebFilter> filters) {
		for (WebFilter filter : filters) {
			if (filter instanceof AuthorizationWebFilter
					&& PrivateFields.read(filter, "authorizationManager") instanceof ReactiveAuthorizationManager<?> manager) {
				return manager;
			}
		}
		return null;
	}

	private static String beanName(SecurityWebFilterChain chain, Map<String, SecurityWebFilterChain> chainBeans) {
		for (Map.Entry<String, SecurityWebFilterChain> entry : chainBeans.entrySet()) {
			if (entry.getValue() == chain) {
				return entry.getKey();
			}
		}
		return null;
	}

	private static String requestMatcher(SecurityWebFilterChain chain) {
		if (chain instanceof MatcherSecurityWebFilterChain) {
			return ExchangeMatchers.describe(PrivateFields.read(chain, "matcher"));
		}
		return chain.getClass().getName();
	}

}
