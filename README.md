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
      "filters": [ "..." ]
    }
  ],
  "shadowed": []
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
  "granted": false,
  "decision": "AuthorityAuthorizationDecision [granted=false, authorities=[ROLE_ADMIN]]"
}
```

| Parameter | Default | Description |
| --- | --- | --- |
| `method` | `GET` | HTTP method |
| `roles` | none | Comma-separated roles, `ROLE_` is added if missing |
| `authorities` | none | Comma-separated authorities used as they are, e.g. `SCOPE_read` |

Without `roles` and `authorities` the request is simulated for an anonymous user. If no chain matches,
`chain` is `null`. The simulated request only carries method and path, so matchers that check headers,
parameters or the remote address will not match.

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

## Getting started

Requirements: Java 17+, Spring Boot 4 with Spring Security (servlet stack).

The library is available through [JitPack](https://jitpack.io/#nyszyedel/spring-security-inspector):

```xml
<repositories>
    <repository>
        <id>jitpack.io</id>
        <url>https://jitpack.io</url>
    </repository>
</repositories>

<dependency>
    <groupId>com.github.nyszyedel</groupId>
    <artifactId>spring-security-inspector</artifactId>
    <version>v0.3.0</version>
</dependency>
```

Gradle:

```kotlin
repositories { maven("https://jitpack.io") }
dependencies { implementation("com.github.nyszyedel:spring-security-inspector:v0.3.0") }
```

Expose the endpoint like any other Actuator endpoint:

```properties
management.endpoints.web.exposure.include=health,securityfilterchains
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

## Roadmap

- [x] Actuator endpoint listing all chains, matchers and filters
- [x] Request simulator: which chain handles a request, and is the user allowed?
- [x] Startup warning for shadowed chains (e.g. `/api/**` registered before `/api/admin/**`)
- [ ] Web UI to browse chains and simulate requests
- [ ] Inventory of all authorization rules and `@PreAuthorize` methods
- [ ] Fluent test assertions: `assertThatRequest(delete("/api/admin/users")).isHandledBy("apiChain")`
- [ ] WebFlux and Spring Boot 3 support, Maven Central release

Ideas and bug reports are welcome in the [issues](https://github.com/nyszyedel/spring-security-inspector/issues).

## Building

```bash
mvn verify
```

## License

[Apache License 2.0](LICENSE)
