# Spring Security Inspector

[![Build](https://github.com/nyszyedel/spring-security-inspector/actions/workflows/build.yml/badge.svg)](https://github.com/nyszyedel/spring-security-inspector/actions/workflows/build.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**See which `SecurityFilterChain` handles a request, what filters it runs, whether a user gets in, and which
chains are never reached.**

Once an application has more than one `SecurityFilterChain`, questions like these come up all the time:

- Why does `/api/orders` return 401 although I configured `permitAll()`?
- Which chain is tried first, and which one wins?
- Is my `httpBasic()` really active on that path?

Spring Security only answers them in `DEBUG` logs, one request at a time. This library adds an Actuator
endpoint that shows **all chains in the order the `FilterChainProxy` tries them**, together with their
request matchers and filters, and **simulates a request** to tell you which chain handles it and whether a
given user is allowed.

## Web UI

Open `/actuator/securityinspector` in the browser to see all chains in order with their authorization rules, the
shadowed ones highlighted, all endpoints with the rule that applies to them, the methods secured by annotations, and simulate requests with a form. The matching chain is marked and the result shows whether the user gets in.

![Web UI: a simulated request is granted because adminChain is shadowed by apiChain](docs/ui.gif)

```properties
management.endpoints.web.exposure.include=securityfilterchains,securityinspector
```

The page is a single HTML file served by Actuator, so it sits behind the same security as your other
Actuator endpoints and needs no extra dependencies. It reads its data from `securityfilterchains`, which
has to be exposed as well.

## Example

```java
@Bean
@Order(1)
SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
    return http.securityMatcher(PathPatternRequestMatcher.pathPattern("/api/**"))
        .authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
        .httpBasic(Customizer.withDefaults())
        .build();
}

@Bean
@Order(2)
SecurityFilterChain defaultChain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll()).build();
}
```

`GET /actuator/securityfilterchains`:

```json
{
  "chains": [
    {
      "order": 0,
      "beanName": "apiChain",
      "requestMatcher": "PathPattern [/api/**]",
      "authorizationRules": [
        { "requestMatcher": "any request", "access": "authenticated" }
      ],
      "filters": [
        "org.springframework.security.web.session.DisableEncodeUrlFilter",
        "org.springframework.security.web.context.request.async.WebAsyncManagerIntegrationFilter",
        "org.springframework.security.web.context.SecurityContextHolderFilter",
        "org.springframework.security.web.header.HeaderWriterFilter",
        "org.springframework.security.web.csrf.CsrfFilter",
        "org.springframework.security.web.authentication.logout.LogoutFilter",
        "org.springframework.security.web.authentication.www.BasicAuthenticationFilter",
        "org.springframework.security.web.savedrequest.RequestCacheAwareFilter",
        "org.springframework.security.web.servletapi.SecurityContextHolderAwareRequestFilter",
        "org.springframework.security.web.authentication.AnonymousAuthenticationFilter",
        "org.springframework.security.web.access.ExceptionTranslationFilter",
        "org.springframework.security.web.access.intercept.AuthorizationFilter"
      ]
    },
    {
      "order": 1,
      "beanName": "defaultChain",
      "requestMatcher": "any request",
      "authorizationRules": [
        { "requestMatcher": "any request", "access": "permitAll" }
      ],
      "filters": [ "..." ]
    }
  ],
  "shadowed": [],
  "shadowedRules": [],
  "missingCsrfProtection": [],
  "unsafeCors": [],
  "missingFrameOptions": [],
  "sessionFixations": [],
  "unhandledEndpoints": [],
  "openWriteEndpoints": [],
  "openActuatorEndpoints": [],
  "openH2Consoles": [],
  "hiddenErrors": null,
  "weakPasswordEncoders": [],
  "uncheckedAudiences": [],
  "mixedRolePrefixes": [],
  "repeatedFilters": [],
  "securedMethods": [],
  "endpoints": []
}
```

Chains registered through `WebSecurityCustomizer#ignoring()` show up too, with `"beanName": null` and no filters.

## Simulate a request

Append the request path to the endpoint, and optionally the HTTP method and the user's roles or authorities:

```
GET /actuator/securityfilterchains/api/admin/users?method=DELETE&roles=USER
```

With an `apiChain` that requires `hasRole("ADMIN")` for `/api/admin/**`:

```json
{
  "method": "DELETE",
  "path": "/api/admin/users",
  "authorities": ["ROLE_USER"],
  "chain": {
    "order": 0,
    "beanName": "apiChain",
    "requestMatcher": "PathPattern [/api/**]",
    "filters": [ "..." ]
  },
  "rule": { "requestMatcher": "PathPattern [/api/admin/**]", "access": "hasRole('ADMIN')" },
  "granted": false,
  "decision": "AuthorityAuthorizationDecision [granted=false, authorities=[ROLE_ADMIN]]",
  "csrfTokenRequired": true
}
```

| Parameter | Default | Description |
| --- | --- | --- |
| `method` | `GET` | HTTP method |
| `roles` | none | Comma-separated roles, `ROLE_` is added if missing |
| `authorities` | none | Comma-separated authorities used as they are, e.g. `SCOPE_read` |

`rule` is the first authorization rule that matches, the one Spring Security applies. Without `roles` and `authorities` the request is simulated for an anonymous user. If no chain matches,
`chain` is `null`. The simulated request only carries method and path, so matchers that check headers,
parameters or the remote address will not match.

`csrfTokenRequired` explains many a 403: such a request is rejected without a CSRF token even if `granted` is `true`.
For a webhook or another client without a session, exclude the path with `csrf.ignoringRequestMatchers(...)` and keep
it that way with a test:

```java
assertThat(inspector).request("POST", "/webhooks/payment").isGranted().requiresNoCsrfToken();
```

## CORS

Add the origin of a page to find out whether its JavaScript can send the request, and the headers it sets:

```
GET /actuator/securityfilterchains/api/orders?method=DELETE&origin=https://shop.example.com&headers=Authorization
```

```json
"cors": {
  "origin": "https://shop.example.com",
  "headers": ["Authorization"],
  "allowed": false,
  "explanation": "SecurityFilterChain 'apiChain' has no CORS support and rejects the preflight, because browsers send it without credentials. Add http.cors(Customizer.withDefaults())."
}
```

The browser asks with an `OPTIONS` request first, the preflight, and this is the request that is simulated. Besides a
missing `http.cors()` the explanation names an origin, method or header that is not allowed, a path without any CORS
configuration, and `*` combined with `allowCredentials`. `@CrossOrigin` and `addCorsMappings` of Spring MVC are
taken into account. With WebFlux only the configuration of Spring Security can be read, otherwise `allowed` is `null`.

In a test:

```java
assertThat(inspector).request("DELETE", "/api/orders")
    .allowsOrigin("https://shop.example.com", "Authorization")
    .blocksOrigin("https://evil.example.com");
```

## Shadowed chains

Chains are tried in order and the first match wins. A specific chain registered after a broader one never sees a
request:

```java
@Bean
@Order(1)
SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
    return http.securityMatcher(PathPatternRequestMatcher.pathPattern("/api/**"))
        .authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
        .build();
}

@Bean
@Order(2)
SecurityFilterChain adminChain(HttpSecurity http) throws Exception {
    return http.securityMatcher(PathPatternRequestMatcher.pathPattern("/api/admin/**"))
        .authorizeHttpRequests((requests) -> requests.anyRequest().hasRole("ADMIN"))
        .build();
}
```

Spring Security starts without complaint, and every `/api/admin/**` request only needs to be authenticated.
The inspector logs a warning once the application is ready:

```
WARN  SecurityFilterChain 'adminChain' never handles /api/admin/**: 'apiChain' (order 0, PathPattern [/api/**])
      is tried first and matches the same requests. Give 'adminChain' a lower @Order.
```

The same findings are listed under `shadowed` in the endpoint response. Detection works on path patterns
(`PathPatternRequestMatcher`, also inside `OrRequestMatcher`) and respects HTTP methods. Turn the warning off with:

```properties
security-inspector.warn-shadowed-chains=false
```

## Shadowed rules

The same happens within a chain, because the first matching rule decides:

```java
http.authorizeHttpRequests((requests) -> requests
    .requestMatchers("/api/**").authenticated()
    .requestMatchers("/api/admin/**").hasRole("ADMIN")  // never applies
    .anyRequest().denyAll());
```

Every logged-in user can call `/api/admin/**`. The inspector warns at startup and lists the rule under
`shadowedRules`:

```
WARN  hasRole('ADMIN') for /api/admin/** in SecurityFilterChain 'apiChain' never applies: authenticated for
      PathPattern [/api/**] comes first and matches the same requests. Move the more specific rule up.
```

A rule for paths that the chain does not handle has no effect either, for example `/admin/**` in a chain with
`securityMatcher("/api/**")`. The inspector reports it the same way:

```
WARN  hasRole('ADMIN') for /admin/** in SecurityFilterChain 'apiChain' never applies: the chain only handles
      PathPattern [/api/**]. Move the rule to the chain that handles these requests.
```

Rules that require the same as the earlier one are not reported. Turn the warning off with:

```properties
security-inspector.warn-shadowed-rules=false
```

## Sessions without CSRF protection

`csrf.disable()` is often copied into a chain to get rid of a 403. If users log in with a form or OAuth2, the browser
sends their session cookie with every request, also with one that another website starts:

```java
@Bean
@Order(1)
SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
    return http.securityMatcher("/api/**")
        .authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
        .csrf((csrf) -> csrf.disable())
        .build();
}

@Bean
@Order(2)
SecurityFilterChain webChain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
        .formLogin(Customizer.withDefaults())
        .build();
}
```

The API looks separate, but both chains share the session. The inspector warns at startup and lists the chain under
`missingCsrfProtection`:

```
WARN  SecurityFilterChain 'apiChain' for PathPattern [/api/**] accepts the session of a logged-in user but does not
      check CSRF tokens, so other websites can send requests in the user's name. Remove csrf.disable(), or make the
      chain stateless if its clients send a token or password with every request.
```

A chain with `SessionCreationPolicy.STATELESS` ignores the session and is not reported, nor is an application without
a login that uses sessions. A session cookie with `SameSite=Strict` or `Lax` also stops most of these requests. In a
test use `assertThat(inspector).protectsSessionsAgainstCsrf()`. Turn the warning off with:

```properties
security-inspector.warn-missing-csrf=false
```

## Sessions shared with every website

`allowedOrigins("*")` fails together with `allowCredentials(true)`, so many projects switch to a pattern:

```java
CorsConfiguration configuration = new CorsConfiguration();
configuration.setAllowedOriginPatterns(List.of("*"));
configuration.setAllowCredentials(true);
```

Now every website may call the application with the cookies of its visitors and read the answer. If users log in with
a session, the inspector warns at startup and lists the chain under `unsafeCors`:

```
WARN  SecurityFilterChain 'webChain' accepts the session of a logged-in user, and CORS allows every origin together
      with credentials, for example for GET /account. Any website the user visits may read the response. List the
      origins you trust, or remove allowCredentials.
```

It checks what applies to each endpoint that needs a login, including `@CrossOrigin` in Spring MVC, and also finds
patterns like `https://*`. Browsers that treat cookies as `SameSite=Lax` by default do not send them to other sites,
but do not rely on it, not every browser does. In a test use `assertThat(inspector).hasNoUnsafeCors()`. Turn the
warning off with:

```properties
security-inspector.warn-unsafe-cors=false
```

## Pages that every website can frame

The H2 console needs frames, so many projects turn the protection off for the whole application:

```java
http.headers((headers) -> headers.frameOptions((frameOptions) -> frameOptions.disable()));
```

Now another website can load a page of the application in an invisible frame and trick logged-in users into clicking on
it. If users log in with a session, the inspector warns:

```
WARN  SecurityFilterChain 'webChain' for any request accepts the session of a logged-in user but lets every website show
      its pages in a frame, so an attacker can trick users into clicking on them. Replace frameOptions.disable() with
      sameOrigin(), or list the websites you trust in a Content-Security-Policy with frame-ancestors.
```

The console works with `sameOrigin()`, too. A chain with a `StaticHeadersWriter` or a header writer of your own is not
reported, because it may write the header. If a proxy in front of the application adds the header, turn the warning off
with:

```properties
security-inspector.warn-missing-frame-options=false
```

## Sessions that survive the login

Spring Security gives a session a new id when a user logs in. Some projects turn that off, often because of a session
that got lost in an old version or behind a load balancer:

```java
http.sessionManagement((sessions) -> sessions.sessionFixation((fixation) -> fixation.none()));
```

Now an attacker can plant the id of their own session in the browser of a user, for example from another subdomain, and
wait for the login. The id stays the same, so the attacker is logged in as that user. The inspector warns:

```
WARN  SecurityFilterChain 'webChain' for any request keeps the session id when a user logs in, so an attacker who planted
      the id in the browser before is logged in as that user, too. Remove sessionFixation().none(), the default changes
      the id and keeps the attributes of the session.
```

A chain with a `SessionAuthenticationStrategy` of your own is not reported, because it may change the id. WebFlux always
changes it. Turn the warning off with:

```properties
security-inspector.warn-session-fixation=false
```

## Endpoints without a chain

A chain with a `securityMatcher` only handles the requests it matches. If it is the only one, Spring Security does
nothing for all other requests:

```java
http.securityMatcher("/api/**")
    .authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
```

`GET /reports` is then open to everybody, although the rule looks like it covers any request. The inspector warns at
startup and lists the endpoints under `unhandledEndpoints`:

```
WARN  No SecurityFilterChain handles GET /reports. Everybody can call these endpoints, without CSRF protection and security
      headers. Add a last chain without securityMatcher that ends in anyRequest().authenticated().
```

Endpoints with a checked annotation such as `@PreAuthorize` are left out, and so are paths that
`WebSecurityCustomizer` ignores on purpose. In a test use `assertThat(inspector).hasNoUnhandledEndpoints()`. Turn the
warning off with:

```properties
security-inspector.warn-unhandled-endpoints=false
```

## Changes without a login

A rule that opens a page for reading often opens more than that:

```java
http.authorizeHttpRequests((requests) -> requests.requestMatchers("/api/products/**").permitAll()
	.anyRequest().authenticated());
```

Everybody can see the products now, and delete them. The inspector warns at startup and lists the endpoints under
`openWriteEndpoints`:

```
WARN  Everybody can change data without a login: DELETE /api/products/{id} because of permitAll for
      PathPattern [/api/products/**]. Open only what has to be open, for example with
      requestMatchers(HttpMethod.GET, ...).permitAll(). An endpoint that is open on purpose needs a rule with its method
      or its exact path.
```

It covers `PUT`, `PATCH` and `DELETE`. `POST` is left out, because logins, registrations and webhooks have to be open. If
you open an endpoint on purpose, say so in the rule, for example with
`requestMatchers(HttpMethod.DELETE, "/newsletter/{token}").permitAll()`. Endpoints with a checked annotation such as
`@PreAuthorize` are not reported. If the application checks the access in its own code, turn the warning off with:

```properties
security-inspector.warn-open-write-endpoints=false
```

## Open Actuator endpoints

`management.endpoints.web.exposure.include=*` is handy while developing. Together with a chain that ends in
`anyRequest().permitAll()`, everybody on the internet can download a heap dump and find passwords, tokens and user
data in it. The inspector warns at startup and lists the endpoints under `openActuatorEndpoints`:

```
WARN  Anonymous users can call sensitive Actuator endpoints: GET /actuator/env shows the configuration, GET
      /actuator/heapdump hands out the memory with passwords, tokens and user data. Require a role for
      EndpointRequest.toAnyEndpoint().excluding("health") before the rule that opens them, or do not expose them.
```

It reports `heapdump`, `env`, `configprops`, `logfile`, `httpexchanges`, `auditevents` and `sessions`, and the
requests that change something: `shutdown`, `restart`, `loggers`, `caches`, `env` and `sessions`. Those only count if
the chain does not ask for a CSRF token. Endpoints on a separate `management.server.port` are not checked. In a test
use `assertThat(inspector).protectsActuatorEndpoints()`. Turn the warning off with:

```properties
security-inspector.warn-open-actuator=false
```

## Open H2 console

To get the H2 console working, tutorials open it for everybody, and the line easily survives until production:

```java
.requestMatchers("/h2-console/**").permitAll()
```

```
WARN  Anonymous users can open the H2 console at /h2-console/*. Whoever knows the database login can run any SQL there,
      and with it code on the server. [...] Set spring.h2.console.enabled=false outside of development, or require a role
      for PathRequest.toH2Console().
```

The console is a servlet of its own and not in the list of endpoints. H2 only answers requests from localhost by
default, but behind a reverse proxy on the same machine every request comes from there. Turn the warning off with:

```properties
security-inspector.warn-open-h2-console=false
```

## Hidden errors

Why does a public endpoint answer `401` although it is open? Often the request failed for another reason. The servlet
container forwards every error that the application does not handle itself to `/error`, and Spring Security checks that
forward too:

```java
.authorizeHttpRequests((requests) -> requests
    .requestMatchers("/api/auth/**").permitAll()
    .anyRequest().authenticated())     // also denies /error
```

Broken JSON for `POST /api/auth/login`, an unknown path or an exception then look like a missing login. A filter that
reads a token and extends `OncePerRequestFilter` usually does not run again for the error page, so even logged-in
clients may get the `401` and sign out. The inspector warns at startup and reports it under `hiddenErrors`:

```
WARN  SecurityFilterChain 'apiChain' denies the error page /error to anonymous users (authenticated). If a request to
      an open endpoint such as POST /api/auth/login fails, they get a 401, a 403 or the login page instead of the 400,
      404 or 500. Add dispatcherTypeMatchers(DispatcherType.ERROR).permitAll() as the first rule.
```

Only the forward is opened by that rule, a direct request to `/error` still needs a login. In a test use
`assertThat(inspector).showsErrorsOfOpenEndpoints()`. Turn the warning off with:

```properties
security-inspector.warn-hidden-errors=false
```

## Weak password encoders

`NoOpPasswordEncoder` often survives from a tutorial. The inspector warns if a `PasswordEncoder` bean stores new
passwords as plain text, with a fast hash such as MD5 or SHA-256, or with BCrypt below its default strength:

```
WARN  PasswordEncoder 'passwordEncoder' does not protect new passwords: NoOpPasswordEncoder stores them as plain text.
      Use PasswordEncoderFactories.createDelegatingPasswordEncoder(), it can still check old passwords if you set the
      old encoder with setDefaultPasswordEncoderForMatches.
```

A `DelegatingPasswordEncoder` is fine as long as it encodes new passwords well, even if it still checks old ones with a
weak encoder. Encoders that are not beans are not found. Turn the warning off with:

```properties
security-inspector.warn-weak-passwords=false
```

## Tokens for other applications

With only `issuer-uri` or `jwk-set-uri`, a resource server accepts every token its authorization server signed, also
one that a user gave to a completely different application. Whoever runs that application can use the token here. The
inspector warns if the decoder of Spring Boot does not check the audience:

```
WARN  JWT decoder 'jwtDecoderByIssuerUri' does not check for whom a token was issued, so a token that a user gave to
      another application of the same authorization server is accepted here, too. Set
      spring.security.oauth2.resourceserver.jwt.audiences to the audience of this application.
```

Your own `NimbusJwtDecoder` is checked as well: one with nothing but `JwtValidators.createDefault()` has the same gap.
A validator you wrote yourself is trusted, because the inspector cannot tell what it checks. Turn the warning off with:

```properties
security-inspector.warn-unchecked-audience=false
```

## Roles with and without prefix

`hasRole("ADMIN")` needs the authority `ROLE_ADMIN`, `hasAuthority("ADMIN")` needs `ADMIN`. A user usually has only one of
them, so an application that uses both locks its administrators out somewhere. The inspector compares all authorization
rules, `@PreAuthorize`, `@Secured` and `@RolesAllowed`:

```
WARN  Role ADMIN is checked with and without the prefix ROLE_, so a user who passes one check fails the other. These need
      the authority ROLE_ADMIN: hasRole('ADMIN') for PathPattern [/admin/**] in chain 'webChain'. These need ADMIN:
      @PreAuthorize("hasAuthority('ADMIN')") at orderService.delete(Long). [...]
```

A check that accepts both, such as `hasAnyAuthority("ADMIN", "ROLE_ADMIN")`, is fine. If the application changes the prefix
with `GrantedAuthorityDefaults`, nothing is checked. Turn the warning off with:

```properties
security-inspector.warn-mixed-role-prefix=false
```

## Filters that run too often

A filter for tokens or API keys is often a `@Component` and also added to a chain with `addFilterBefore`. Spring Boot
registers every filter bean for all requests, so the filter also runs where nobody expects it:

```
WARN  Filter 'apiKeyFilter' is part of chain 'apiChain', but it is also a bean, and Spring runs filter beans for every
      request. So it runs for the requests of chain 'webChain'. Create the filter in the method that builds the chain
      instead of declaring it as a bean. A servlet filter can stay a bean with a FilterRegistrationBean that calls
      setEnabled(false).
```

A `OncePerRequestFilter` that is part of every chain does no harm and is not reported. Other filters, and every
`WebFilter` of a WebFlux application, run twice. Turn the warning off with:

```properties
security-inspector.warn-repeated-filter=false
```

## Stop the start

Warnings are easy to miss. With this property the application does not start if one of the checks finds a problem:

```properties
security-inspector.fail-on-problems=true
```

It stops before the server accepts requests, and lists all problems at once with the property that accepts each of them:

```
APPLICATION FAILED TO START

Description:

The security setup has problems:

- PasswordEncoder 'passwordEncoder' does not protect new passwords: [...] (security-inspector.warn-weak-passwords)
```

## Authorization rules

Every chain lists its `authorizeHttpRequests` rules under `authorizationRules`, in the order they are checked:

```json
"authorizationRules": [
  { "requestMatcher": "PathPattern [GET /api/products]", "access": "permitAll" },
  { "requestMatcher": "PathPattern [/api/admin/**]", "access": "hasRole('ADMIN')" },
  { "requestMatcher": "any request", "access": "authenticated" }
]
```

`access` reads like the configuration: `permitAll`, `denyAll`, `hasRole('ADMIN')`, `hasAnyAuthority('SCOPE_read',
'SCOPE_write')`, `authenticated`, `fullyAuthenticated`, `rememberMe`, `anonymous` or the SpEL expression of
`WebExpressionAuthorizationManager`. Custom `AuthorizationManager`s show their class name.

## Endpoints

`endpoints` lists every controller method and Actuator endpoint with the rule that applies to it, and whether an
anonymous user can call it:

```json
"endpoints": [
  {
    "method": "DELETE",
    "pattern": "/api/admin/users/{id}",
    "handler": "com.example.UserController#delete(long)",
    "chain": "apiChain",
    "access": "hasRole('ADMIN')",
    "annotations": [],
    "open": false
  },
  {
    "method": "GET",
    "pattern": "/actuator/env",
    "handler": "Actuator web endpoint 'env'",
    "chain": "defaultChain",
    "access": "permitAll",
    "annotations": [],
    "open": true
  }
]
```

An endpoint is not open if its method has an annotation such as `@PreAuthorize` that is checked, those are listed under
`annotations`. `access` is `unsecured` if no authorization rule is checked at all. Each endpoint is tried with a sample
path that has `x` for every path variable, so a rule for `/orders/{id:[0-9]+}` is not found. Functional endpoints and
static resources are not listed, nor are Actuator endpoints on a separate `management.server.port`. If a custom rule throws an exception for the sample request, `access`
starts with `unknown` and the endpoint does not count as open, as a real request would fail too.

A test can make sure that no endpoint becomes public by accident, see [Testing](#testing).

## Secured methods

`securedMethods` lists every bean method guarded by `@PreAuthorize`, `@PostAuthorize`, `@PreFilter`, `@PostFilter`,
`@Secured`, `@RolesAllowed`, `@PermitAll` or `@DenyAll`, including annotations on the class and composed
annotations such as a custom `@IsAdmin`:

```json
"securedMethods": [
  {
    "beanName": "orderService",
    "className": "com.example.OrderService",
    "method": "cancel(Long)",
    "annotations": ["@PreAuthorize(\"hasRole('ADMIN')\")"],
    "ignoredAnnotations": []
  },
  {
    "beanName": "orderService",
    "className": "com.example.OrderService",
    "method": "refund(Long)",
    "annotations": ["@Secured({\"ROLE_SUPPORT\"})"],
    "ignoredAnnotations": ["@Secured({\"ROLE_SUPPORT\"})"]
  }
]
```

Beans are inspected by type, so none is created early. In tests the same list is available from
`inspector.securedMethods()`.

Annotations only work when the matching method security is enabled: `@EnableMethodSecurity` for the pre and post
annotations, plus `securedEnabled = true` for `@Secured` and `jsr250Enabled = true` for `@RolesAllowed`,
`@PermitAll` and `@DenyAll`. Without it they are silently ignored and the method is open to everyone. The inspector
lists those under `ignoredAnnotations`, marks them in the web UI and logs a warning once the application is ready:

```
WARN  @Secured({"ROLE_SUPPORT"}) on orderService.refund(Long) is not checked.
      Add @EnableMethodSecurity(securedEnabled = true) to a configuration class.
```

An enabled annotation is ignored just as silently on a `private`, `final` or `static` method. Spring checks method
security in a proxy, a subclass of the bean, and a subclass only sees calls of methods it can override. For these methods
`obstacle` names the modifier that is in the way:

```
WARN  @PreAuthorize("hasRole('ADMIN')") on orderService.refund(Long) is not checked. Spring checks it in a proxy, and a
      proxy never sees calls of a private method. Move the annotation to a method that other beans call and that is not
      private, final or static.
```

Turn the warning off with:

```properties
security-inspector.warn-ignored-method-security=false
```

## WebFlux

In a WebFlux application the inspector reads the `SecurityWebFilterChain`s instead, with the same endpoint, web UI,
warnings and test assertions:

```java
@Bean
@Order(1)
SecurityWebFilterChain apiChain(ServerHttpSecurity http) {
    return http.securityMatcher(ServerWebExchangeMatchers.pathMatchers("/api/**"))
        .authorizeExchange((exchanges) -> exchanges.pathMatchers("/api/admin/**").hasRole("ADMIN")
            .anyExchange().authenticated())
        .httpBasic(Customizer.withDefaults())
        .build();
}
```

Matchers are shown the same way as on the servlet stack, for example `PathPattern [/api/**]`, and `authorizeExchange`
rules as `permitAll`, `denyAll`, `hasRole('ADMIN')`, `hasAnyAuthority(...)` or `authenticated`. Reactive method
security (`@EnableReactiveMethodSecurity`) only checks `@PreAuthorize`, `@PostAuthorize`, `@PreFilter` and
`@PostFilter`, so `@Secured` and the JSR-250 annotations are reported as ignored there.

Matchers and authorization managers are reactive, and the inspector waits for their result. Actuator already calls
the endpoint on a thread that may block; in your own code, call the inspector from tests or from a blocking thread,
not from a request handler.

## Getting started

Requirements: Java 17+, Spring Boot 3.5 or 4 with Spring Security, on the servlet stack or on WebFlux. On Spring
Boot 3.5, chains configured with plain strings like `securityMatcher("/api/**")` use MVC or Ant matchers, which the
inspector reads as well.

Version 1.0.0 with everything described here is not released yet. Until then use 0.6.0 from
[JitPack](https://jitpack.io/#nyszyedel/spring-security-inspector), or run `mvn install` in a clone of this repository.

From 1.0.0 on the library is available from Maven Central:

```xml
<dependency>
    <groupId>io.github.nyszyedel</groupId>
    <artifactId>spring-security-inspector</artifactId>
    <version>1.0.0</version>
</dependency>
```

Gradle:

```kotlin
dependencies { implementation("io.github.nyszyedel:spring-security-inspector:1.0.0") }
```

Versions before 1.0.0 are only available through [JitPack](https://jitpack.io/#nyszyedel/spring-security-inspector)
as `com.github.nyszyedel:spring-security-inspector`.

Expose the endpoint like any other Actuator endpoint:

```properties
management.endpoints.web.exposure.include=health,securityfilterchains,securityinspector
```

The endpoint describes your security setup, so secure it the same way you secure other sensitive Actuator
endpoints and avoid exposing it in production.

### Without Actuator

The auto-configuration always registers a `SecurityFilterChainInspector` bean, so you can use it in your own
code or tests:

```java
@Autowired
SecurityFilterChainInspector inspector;

@Test
void apiChainUsesBasicAuth() {
    assertThat(inspector.describe().get(0).filters())
        .contains(BasicAuthenticationFilter.class.getName());
}

@Test
void onlyAdminsCanDeleteUsers() {
    assertThat(inspector.simulate("DELETE", "/api/admin/users", List.of("ROLE_USER")).granted()).isFalse();
    assertThat(inspector.simulate("DELETE", "/api/admin/users", List.of("ROLE_ADMIN")).granted()).isTrue();
}

@Test
void everyChainIsReachable() {
    assertThat(inspector.shadowedChains()).isEmpty();
}
```

## Testing

Keep the security setup from breaking unnoticed with AssertJ assertions. They need `assertj-core` on the test
classpath, which `spring-boot-starter-test` already brings:

```java
import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;

@SpringBootTest
class SecurityRulesTests {

    @Autowired
    SecurityFilterChainInspector inspector;

    @Test
    void setupHasNoProblems() {
        assertThat(inspector).hasNoProblems();
    }

    @Test
    void chainsAreTriedInTheRightOrder() {
        assertThat(inspector).hasNoShadowedChains()
            .hasNoShadowedRules()
            .hasChainsInOrder("adminChain", "apiChain", "defaultChain");
    }

    @Test
    void newEndpointsAreNotPublicByAccident() {
        assertThat(inspector).hasNoOpenEndpointsExcept("GET /api/products", "/login");
    }

    @Test
    void onlyAdminsCanDeleteUsers() {
        assertThat(inspector).request("DELETE", "/api/admin/users").isDenied();
        assertThat(inspector).request("DELETE", "/api/admin/users").withRoles("USER").isDenied();
        assertThat(inspector).request("DELETE", "/api/admin/users")
            .withRoles("ADMIN")
            .isHandledBy("adminChain")
            .isGranted();
    }

    @Test
    void readScopeCanListOrders() {
        assertThat(inspector).request("GET", "/api/orders").withAuthorities("SCOPE_read").isGranted();
    }

}
```

`hasNoProblems` runs every check that also warns at startup and lists all findings at once. If one of them is fine in
your application, use `hasNoProblemsExcept(SecurityProblem.MISSING_CSRF)`.

Requests are simulated, nothing is sent and no controller runs. The user is anonymous unless roles or
authorities are given, and `withRoles` adds the `ROLE_` prefix. A failing assertion says what happened instead:

```
Expected DELETE /api/admin/users for a user with [ROLE_USER] to be denied but 'apiChain' (order 0) grants it:
AuthorizationDecision [granted=true]
```

`hasNoOpenEndpointsExcept` lists the endpoints that anonymous users can call although you did not expect it:

```
Expected these endpoints to need authentication but anonymous users can call them:
- POST /api/orders (permitAll), handled by com.example.OrderController#create(Order)
```

### Security snapshot

`matchesSnapshot` compares all endpoints with a text file in your repository:

```java
@Test
void accessRulesAreReviewed() {
    assertThat(inspector).matchesSnapshot(Path.of("src/test/resources/security-snapshot.txt"));
}
```

The first run creates the file, one line for each endpoint. Commit it, and from then on every change of the access
rules shows up in the pull request, even if somebody only moved a matcher:

```
The endpoints do not match the snapshot src/test/resources/security-snapshot.txt:
- DELETE /api/orders/{id} -> hasRole('ADMIN')
+ DELETE /api/orders/{id} -> authenticated
+ GET /api/orders/export -> permitAll [open]
```

If the change is intended, run `mvn test -Dsecurity-inspector.update-snapshot=true` and commit the new file. With
Gradle, pass the system property on to the test task. Custom rules appear with their class name only, so a change
inside of them is not noticed.

## Roadmap

- [x] Actuator endpoint listing all chains, matchers and filters
- [x] Request simulator: which chain handles a request, and is the user allowed?
- [x] Startup warning for shadowed chains (e.g. `/api/**` registered before `/api/admin/**`)
- [x] Warning for authorization rules that never apply because an earlier rule matches first
- [x] Warning for chains that use sessions without CSRF protection
- [x] Warning if CORS shares sessions with every website
- [x] Warning for pages that every website can show in a frame
- [x] Warning for sessions that keep their id when a user logs in
- [x] Warning for endpoints that no chain handles
- [x] Warning for endpoints that change data without a login
- [x] Warning for sensitive Actuator endpoints that everybody can call
- [x] Warning if everybody can open the H2 console
- [x] Warning if errors of open endpoints are hidden behind a 401 or 403
- [x] Warning for password encoders that do not protect passwords
- [x] Warning if tokens for other applications are accepted
- [x] Stop the start of an application with security problems
- [x] Web UI to browse chains and simulate requests
- [x] Inventory of all authorization rules and `@PreAuthorize` methods, with a warning for ignored annotations
- [x] Fluent test assertions: `assertThat(inspector).request("DELETE", "/api/admin/users").isDenied()`
- [x] Inventory of all endpoints with their rule, and a test assertion against accidentally public ones
- [x] Security snapshot: a reviewed file with the rule of every endpoint
- [x] CORS check: can a page from another origin send the request, and if not, why?
- [x] WebFlux and Spring Boot 3 support, Maven Central release

Ideas and bug reports are welcome in the [issues](https://github.com/nyszyedel/spring-security-inspector/issues).

## Building

```bash
mvn verify
```

The tests run against Spring Boot 4 by default. To run them against Spring Boot 3.5:

```bash
mvn verify -Pboot3
```

To try the web UI, run `io.github.nyszyedel.securityinspector.demo.DemoApplication` from the test sources
and open http://localhost:8080/actuator/securityinspector. It contains a shadowed chain and a weak password encoder on purpose.

## License

[Apache License 2.0](LICENSE)
