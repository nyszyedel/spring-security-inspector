# Spring Security Inspector

[![Build](https://github.com/nyszyedel/spring-security-inspector/actions/workflows/build.yml/badge.svg)](https://github.com/nyszyedel/spring-security-inspector/actions/workflows/build.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**See which `SecurityFilterChain` handles a request, and what filters it runs.**

Once an application has more than one `SecurityFilterChain`, questions like these come up all the time:

- Why does `/api/orders` return 401 although I configured `permitAll()`?
- Which chain is tried first, and which one wins?
- Is my `httpBasic()` really active on that path?

Spring Security only answers them in `DEBUG` logs, one request at a time. This library adds an Actuator
endpoint that shows **all chains in the order the `FilterChainProxy` tries them**, together with their
request matchers and filters.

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
  ]
}
```

Chains registered through `WebSecurityCustomizer#ignoring()` show up too, with `"beanName": null` and no filters.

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
    <version>v0.1.1</version>
</dependency>
```

Gradle:

```kotlin
repositories { maven("https://jitpack.io") }
dependencies { implementation("com.github.nyszyedel:spring-security-inspector:v0.1.1") }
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
```

## Roadmap

- [x] Actuator endpoint listing all chains, matchers and filters
- [ ] Startup warning for shadowed chains (e.g. `/api/**` registered before `/api/admin/**`)
- [ ] Test helper: "which chain handles `GET /api/orders`?"
- [ ] Small web UI to browse chains and filters
- [ ] Maven Central release

Ideas and bug reports are welcome in the [issues](https://github.com/nyszyedel/spring-security-inspector/issues).

## Building

```bash
mvn verify
```

## License

[Apache License 2.0](LICENSE)
