package io.github.nyszyedel.securityinspector;

import java.lang.annotation.Annotation;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import jakarta.servlet.Filter;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.AbstractAuthenticationProcessingFilter;
import org.springframework.security.web.context.DelegatingSecurityContextRepository;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.header.HeaderWriterFilter;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.ClassUtils;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.filter.CorsFilter;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * {@link SecurityFilterChainInspector} for servlet applications. Reads the filter chains of the application's
 * {@link FilterChainProxy}.
 * <p>
 * The proxy is looked up on every call, so the inspector can be created before Spring Security
 * has built its filter chains.
 */
public class ServletSecurityFilterChainInspector implements SecurityFilterChainInspector {

	static final String FILTER_CHAIN_PROXY_BEAN_NAME = "springSecurityFilterChain";

	private static final boolean HANDLER_MAPPINGS_PRESENT = ClassUtils.isPresent(
			"org.springframework.web.servlet.mvc.method.RequestMappingInfoHandlerMapping",
			ServletSecurityFilterChainInspector.class.getClassLoader());

	private final ListableBeanFactory beanFactory;

	public ServletSecurityFilterChainInspector(ListableBeanFactory beanFactory) {
		this.beanFactory = beanFactory;
	}

	@Override
	public List<SecurityFilterChainDescription> describe() {
		List<SecurityFilterChain> chains = filterChains();
		Map<String, SecurityFilterChain> chainBeans = this.beanFactory.getBeansOfType(SecurityFilterChain.class);
		List<SecurityFilterChainDescription> descriptions = new ArrayList<>(chains.size());
		for (int i = 0; i < chains.size(); i++) {
			descriptions.add(describe(i, chains.get(i), chainBeans));
		}
		return descriptions;
	}

	@Override
	public SecurityRequestSimulation simulate(String method, String path, List<String> authorities) {
		HttpServletRequest request = SimulatedRequest.create(method, path, servletContext());
		List<SecurityFilterChain> chains = filterChains();
		for (int i = 0; i < chains.size(); i++) {
			SecurityFilterChain chain = chains.get(i);
			if (chain.matches(request)) {
				SecurityFilterChainDescription description = describe(i, chain,
						this.beanFactory.getBeansOfType(SecurityFilterChain.class));
				AuthorizationResult result = authorize(chain, request, authorities);
				return new SecurityRequestSimulation(method, path, authorities, description, matchingRule(chain, request),
						(result != null) ? result.isGranted() : null, (result != null) ? result.toString() : null)
					.withCsrfTokenRequired(requiresCsrfToken(chain, request));
			}
		}
		return new SecurityRequestSimulation(method, path, authorities, null, null, null, null);
	}

	@Override
	public CorsSimulation simulateCors(String origin, String method, String path, List<String> headers) {
		CorsRequest cors = new CorsRequest(origin, method, path, headers);
		HttpServletRequest first = SimulatedRequest.create(cors.firstMethod(), path, cors.preflightHeaders(),
				servletContext());
		SecurityFilterChain chain = filterChains().stream()
			.filter((candidate) -> candidate.matches(first))
			.findFirst()
			.orElse(null);
		CorsFilter filter = (chain != null) ? filter(chain, CorsFilter.class) : null;
		if (filter != null && PrivateFields.read(filter, "configSource") instanceof CorsConfigurationSource source) {
			CorsConfiguration configuration = source.getCorsConfiguration(first);
			if (configuration != null || cors.needsPreflight()) {
				return cors.check(configuration);
			}
		}
		if (filter == null && hasOwnCorsFilter()) {
			return cors.unknown("The application has a CorsFilter outside of Spring Security. It only answers a preflight "
					+ "if it is ordered before Spring Security.");
		}
		if (chain != null && cors.needsPreflight() && !answersPreflight(chain) && isDenied(chain, first)) {
			return cors.blocked(CorsRequest.missingSupport(
					beanName(chain, this.beanFactory.getBeansOfType(SecurityFilterChain.class))));
		}
		if (!HANDLER_MAPPINGS_PRESENT) {
			return cors.unknown("Spring Security leaves CORS to the application.");
		}
		HttpServletRequest preflight = SimulatedRequest.create("OPTIONS", path, cors.preflightHeaders(),
				servletContext());
		return cors.check(ServletHandlerMappings.corsConfiguration(this.beanFactory, preflight));
	}

	/**
	 * Since Spring Security 7.1 a chain can ask Spring MVC for the answer, with a filter that older versions lack.
	 */
	private static boolean answersPreflight(SecurityFilterChain chain) {
		return filterNames(chain).contains("org.springframework.web.filter.PreFlightRequestFilter");
	}

	private static boolean requiresCsrfToken(SecurityFilterChain chain, HttpServletRequest request) {
		CsrfFilter filter = filter(chain, CsrfFilter.class);
		return filter != null
				&& PrivateFields.read(filter, "requireCsrfProtectionMatcher") instanceof RequestMatcher matcher
				&& matcher.matches(request);
	}

	private static boolean isDenied(SecurityFilterChain chain, HttpServletRequest request) {
		AuthorizationResult result = authorize(chain, request, List.of());
		return result != null && !result.isGranted();
	}

	private boolean hasOwnCorsFilter() {
		return this.beanFactory.getBeanNamesForType(CorsFilter.class).length > 0
				|| this.beanFactory.getBeansOfType(FilterRegistrationBean.class)
					.values()
					.stream()
					.anyMatch((registration) -> registration.getFilter() instanceof CorsFilter);
	}

	@Override
	public List<ShadowedSecurityFilterChain> shadowedChains() {
		List<SecurityFilterChain> chains = filterChains();
		Map<String, SecurityFilterChain> chainBeans = this.beanFactory.getBeansOfType(SecurityFilterChain.class);
		List<ShadowedSecurityFilterChain> shadowed = new ArrayList<>();
		ServletContext servletContext = servletContext();
		for (int i = 1; i < chains.size(); i++) {
			if (!(chains.get(i) instanceof DefaultSecurityFilterChain chain)) {
				continue;
			}
			for (RequestPatterns.RequestPattern pattern : RequestPatterns.of(String.valueOf(chain.getRequestMatcher()))) {
				List<HttpServletRequest> requests = pattern
					.requests((method, path) -> SimulatedRequest.create(method, path, servletContext))
					.stream()
					.filter(chain::matches)
					.toList();
				for (int j = 0; j < i && !requests.isEmpty(); j++) {
					SecurityFilterChain earlier = chains.get(j);
					if (requests.stream().allMatch(earlier::matches)) {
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
		List<SecurityFilterChain> chains = filterChains();
		Map<String, SecurityFilterChain> chainBeans = this.beanFactory.getBeansOfType(SecurityFilterChain.class);
		ServletContext servletContext = servletContext();
		List<ShadowedAuthorizationRule> shadowed = new ArrayList<>();
		for (int i = 0; i < chains.size(); i++) {
			AuthorizationManager<HttpServletRequest> manager = authorizationManager(chains.get(i));
			if (manager != null) {
				SecurityFilterChain chain = chains.get(i);
				shadowed.addAll(ShadowedRules.find(
						new ShadowedRules.Chain<>(beanName(chain, chainBeans), i, requestMatcher(chain), chain::matches,
								AuthorizationRules.rules(manager)),
						(method, path) -> SimulatedRequest.create(method, path, servletContext)));
			}
		}
		return shadowed;
	}

	@Override
	public List<MissingCsrfProtection> missingCsrfProtection() {
		List<SecurityFilterChain> chains = filterChains();
		Set<Integer> sessionChains = sessionChains(chains);
		return describe().stream()
			.filter(MissingCsrfProtection::needsLogin)
			.filter((description) -> sessionChains.contains(description.order()))
			.filter((description) -> filter(chains.get(description.order()), CsrfFilter.class) == null)
			.map(MissingCsrfProtection::of)
			.toList();
	}

	@Override
	public List<UnsafeCors> unsafeCors() {
		return UnsafeCors.find(this, sessionChains(filterChains()));
	}

	@Override
	public List<MissingFrameOptions> missingFrameOptions() {
		List<SecurityFilterChain> chains = filterChains();
		Set<Integer> sessionChains = sessionChains(chains);
		return describe().stream()
			.filter(MissingCsrfProtection::needsLogin)
			.filter((description) -> sessionChains.contains(description.order()))
			.filter((description) -> MissingFrameOptions.allowsFrames(headerWriters(chains.get(description.order()))))
			.map(MissingFrameOptions::of)
			.toList();
	}

	@Override
	public List<SessionFixation> sessionFixations() {
		List<SecurityFilterChain> chains = filterChains();
		Set<Integer> sessionChains = sessionChains(chains);
		return describe().stream()
			.filter((description) -> sessionChains.contains(description.order()))
			.filter((description) -> keepsSessionId(chains.get(description.order())))
			.map(SessionFixation::of)
			.toList();
	}

	private static boolean keepsSessionId(SecurityFilterChain chain) {
		return chain.getFilters()
			.stream()
			.filter(AbstractAuthenticationProcessingFilter.class::isInstance)
			.anyMatch((filter) -> SessionFixation.keepsSessionId(PrivateFields.read(filter, "sessionStrategy")));
	}

	private static List<?> headerWriters(SecurityFilterChain chain) {
		HeaderWriterFilter filter = filter(chain, HeaderWriterFilter.class);
		return (filter != null && PrivateFields.read(filter, "headerWriters") instanceof List<?> writers) ? writers
				: List.of();
	}

	/**
	 * Positions of the chains that accept the session of a logged-in user. The login may be in another chain.
	 */
	private static Set<Integer> sessionChains(List<SecurityFilterChain> chains) {
		boolean login = chains.stream()
			.flatMap((chain) -> chain.getFilters().stream())
			.anyMatch((filter) -> filter instanceof AbstractAuthenticationProcessingFilter && usesSession(filter));
		return IntStream.range(0, chains.size())
			.filter((i) -> login && usesSession(filter(chains.get(i), SecurityContextHolderFilter.class)))
			.boxed()
			.collect(Collectors.toSet());
	}

	@Override
	public HiddenErrors hiddenErrors() {
		String errorPath = HANDLER_MAPPINGS_PRESENT ? Endpoints.errorPath(ServletHandlerMappings.of(this.beanFactory))
				: null;
		EndpointDescription open = endpoints().stream()
			.filter(EndpointDescription::open)
			.min(Comparator.comparing((endpoint) -> endpoint.handler().startsWith("Actuator")))
			.orElse(null);
		if (errorPath == null || open == null) {
			return null;
		}
		HttpServletRequest request = SimulatedRequest.createError(errorPath, servletContext());
		List<SecurityFilterChain> chains = filterChains();
		SecurityFilterChain chain = chains.stream()
			.filter((candidate) -> candidate.matches(request))
			.findFirst()
			.orElse(null);
		if (chain == null || !checksErrorPage(chain) || !isDenied(chain, request)) {
			return null;
		}
		return new HiddenErrors(errorPath, beanName(chain, this.beanFactory.getBeansOfType(SecurityFilterChain.class)),
				chains.indexOf(chain), matchingRule(chain, request),
				(open.method().equals("ANY") ? "" : open.method() + " ") + open.pattern());
	}

	private static boolean checksErrorPage(SecurityFilterChain chain) {
		AuthorizationFilter filter = filter(chain, AuthorizationFilter.class);
		return filter != null && Boolean.TRUE.equals(PrivateFields.read(filter, "filterErrorDispatch"));
	}

	private static boolean usesSession(Filter filter) {
		return filter != null && isSession(PrivateFields.read(filter, "securityContextRepository"));
	}

	private static boolean isSession(Object repository) {
		if (repository instanceof DelegatingSecurityContextRepository
				&& PrivateFields.read(repository, "delegates") instanceof List<?> delegates) {
			return delegates.stream().anyMatch(ServletSecurityFilterChainInspector::isSession);
		}
		return repository instanceof HttpSessionSecurityContextRepository;
	}

	@Override
	public List<SecuredMethodDescription> securedMethods() {
		return SecuredMethods.of(this.beanFactory);
	}

	@Override
	public List<EndpointDescription> endpoints() {
		return HANDLER_MAPPINGS_PRESENT ? Endpoints.describe(ServletHandlerMappings.of(this.beanFactory), this) : List.of();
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

	@Override
	@SuppressWarnings({ "unchecked", "rawtypes" })
	public List<OpenH2Console> openH2Consoles() {
		Map<String, ServletRegistrationBean<?>> servlets = (Map) this.beanFactory
			.getBeansOfType(ServletRegistrationBean.class, true, false);
		return OpenH2Console.find(this, servlets);
	}

	@Override
	public List<WeakPasswordEncoder> weakPasswordEncoders() {
		return WeakPasswordEncoder.find(this.beanFactory);
	}

	@Override
	public List<UncheckedAudience> uncheckedAudiences() {
		return UncheckedAudience.find(this.beanFactory, "JwtDecoder");
	}

	@Override
	public List<MixedRolePrefix> mixedRolePrefixes() {
		return MixedRolePrefix.find(this, this.beanFactory);
	}

	@Override
	public List<RepeatedFilter> repeatedFilters() {
		Map<String, Filter> filters = new TreeMap<>(this.beanFactory.getBeansOfType(Filter.class, false, false));
		this.beanFactory.getBeansOfType(FilterRegistrationBean.class)
			.values()
			.forEach((registration) -> filters.values().removeIf((filter) -> filter == registration.getFilter()));
		filters.keySet().removeIf(this::hasRegistrationAnnotation);
		return RepeatedFilter.find(filters, filterChains().stream().map(SecurityFilterChain::getFilters).toList(),
				describe(), OncePerRequestFilter.class::isInstance);
	}

	/** The annotation is new in Spring Boot 3.5. */
	private boolean hasRegistrationAnnotation(String beanName) {
		String annotation = "org.springframework.boot.web.servlet.FilterRegistration";
		return ClassUtils.isPresent(annotation, null) && this.beanFactory.findAnnotationOnBean(beanName,
				ClassUtils.resolveClassName(annotation, null).asSubclass(Annotation.class)) != null;
	}

	private List<SecurityFilterChain> filterChains() {
		if (!this.beanFactory.containsBean(FILTER_CHAIN_PROXY_BEAN_NAME)) {
			return List.of();
		}
		Object filter = this.beanFactory.getBean(FILTER_CHAIN_PROXY_BEAN_NAME);
		return (filter instanceof FilterChainProxy proxy) ? proxy.getFilterChains() : List.of();
	}

	private ServletContext servletContext() {
		return this.beanFactory.getBeanProvider(ServletContext.class).getIfAvailable();
	}

	private static SecurityFilterChainDescription describe(int order, SecurityFilterChain chain,
			Map<String, SecurityFilterChain> chainBeans) {
		return new SecurityFilterChainDescription(order, beanName(chain, chainBeans), requestMatcher(chain),
				filterNames(chain), authorizationRules(chain));
	}

	private static List<AuthorizationRuleDescription> authorizationRules(SecurityFilterChain chain) {
		AuthorizationManager<HttpServletRequest> manager = authorizationManager(chain);
		return (manager != null) ? AuthorizationRules.of(manager) : List.of();
	}

	private static AuthorizationRuleDescription matchingRule(SecurityFilterChain chain, HttpServletRequest request) {
		AuthorizationManager<HttpServletRequest> manager = authorizationManager(chain);
		return (manager != null) ? AuthorizationRules.matching(manager, request) : null;
	}

	private static AuthorizationResult authorize(SecurityFilterChain chain, HttpServletRequest request,
			List<String> authorities) {
		Supplier<Authentication> authentication = () -> SimulatedAuthentication.of(authorities);
		AuthorizationManager<HttpServletRequest> manager = authorizationManager(chain);
		return (manager != null) ? manager.authorize(authentication, request) : null;
	}

	private static AuthorizationManager<HttpServletRequest> authorizationManager(SecurityFilterChain chain) {
		AuthorizationFilter filter = filter(chain, AuthorizationFilter.class);
		return (filter != null) ? filter.getAuthorizationManager() : null;
	}

	private static <T extends Filter> T filter(SecurityFilterChain chain, Class<T> type) {
		return chain.getFilters().stream().filter(type::isInstance).map(type::cast).findFirst().orElse(null);
	}

	private static String beanName(SecurityFilterChain chain, Map<String, SecurityFilterChain> chainBeans) {
		for (Map.Entry<String, SecurityFilterChain> entry : chainBeans.entrySet()) {
			if (entry.getValue() == chain) {
				return entry.getKey();
			}
		}
		return null;
	}

	private static String requestMatcher(SecurityFilterChain chain) {
		if (chain instanceof DefaultSecurityFilterChain defaultChain) {
			return String.valueOf(defaultChain.getRequestMatcher());
		}
		return chain.getClass().getName();
	}

	private static List<String> filterNames(SecurityFilterChain chain) {
		return chain.getFilters().stream().map(Filter::getClass).map(Class::getName).toList();
	}

}
