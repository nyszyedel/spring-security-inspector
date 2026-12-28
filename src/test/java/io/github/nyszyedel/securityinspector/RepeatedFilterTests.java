package io.github.nyszyedel.securityinspector;

import java.io.IOException;
import java.util.List;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.SecurityWebFiltersOrder;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;

import static io.github.nyszyedel.securityinspector.TestMatchers.pathPattern;
import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

class RepeatedFilterTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void findsFilterThatRunsForAnotherChain() {
		this.contextRunner.withUserConfiguration(TwoChains.class)
			.withBean("tokenFilter", TokenFilter.class)
			.run((context) -> {
				SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

				assertThat(inspector.repeatedFilters()).containsExactly(
						new RepeatedFilter("tokenFilter", List.of("'apiChain'"), List.of("'webChain'"), false));
				assertThat(inspector).hasNoProblemsExcept(SecurityProblem.REPEATED_FILTER);
				assertThat(inspector.repeatedFilters().get(0).message()).startsWith(
						"Filter 'tokenFilter' is part of chain 'apiChain', but it is also a bean, and Spring runs filter "
								+ "beans for every request. So it runs for the requests of chain 'webChain'.");
			});
	}

	@Test
	void findsFilterThatRunsTwice() {
		this.contextRunner.withUserConfiguration(OneChain.class)
			.withBean("plainFilter", PlainFilter.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).repeatedFilters())
				.containsExactly(new RepeatedFilter("plainFilter", List.of("'chain'"), List.of(), true)));
	}

	@Test
	void acceptsFilterThatRunsOncePerRequestInEveryChain() {
		this.contextRunner.withUserConfiguration(OneChain.class)
			.withBean("tokenFilter", TokenFilter.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class)).hasNoProblems());
	}

	@Test
	void acceptsFilterWithItsOwnRegistration() {
		this.contextRunner.withUserConfiguration(TwoChains.class, DisabledRegistration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class)).hasNoProblems());
	}

	@Test
	void findsWebFilterThatRunsTwice() {
		new ReactiveWebApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
			.withUserConfiguration(ReactiveChain.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).repeatedFilters())
				.containsExactly(new RepeatedFilter("tokenWebFilter", List.of("'chain'"), List.of(), true)));
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class TwoChains {

		@Bean
		@Order(1)
		SecurityFilterChain apiChain(HttpSecurity http, TokenFilter filter) throws Exception {
			return http.securityMatcher(pathPattern("/api/**"))
				.addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class)
				.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
				.build();
		}

		@Bean
		@Order(2)
		SecurityFilterChain webChain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated()).build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class DisabledRegistration {

		@Bean
		TokenFilter tokenFilter() {
			return new TokenFilter();
		}

		@Bean
		FilterRegistrationBean<TokenFilter> registration(TokenFilter filter) {
			FilterRegistrationBean<TokenFilter> registration = new FilterRegistrationBean<>(filter);
			registration.setEnabled(false);
			return registration;
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	static class OneChain {

		@Bean
		SecurityFilterChain chain(HttpSecurity http, List<OwnFilter> filters) throws Exception {
			for (OwnFilter filter : filters) {
				http.addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class);
			}
			return http.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated()).build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebFluxSecurity
	static class ReactiveChain {

		@Bean
		TokenWebFilter tokenWebFilter() {
			return new TokenWebFilter();
		}

		@Bean
		SecurityWebFilterChain chain(ServerHttpSecurity http, TokenWebFilter filter) {
			return http.addFilterAt(filter, SecurityWebFiltersOrder.AUTHENTICATION)
				.authorizeExchange((exchanges) -> exchanges.anyExchange().authenticated())
				.build();
		}

	}

	interface OwnFilter extends Filter {

	}

	static class TokenFilter extends OncePerRequestFilter implements OwnFilter {

		@Override
		protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
				throws ServletException, IOException {
			chain.doFilter(request, response);
		}

	}

	static class PlainFilter implements OwnFilter {

		@Override
		public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
				throws IOException, ServletException {
			chain.doFilter(request, response);
		}

	}

	static class TokenWebFilter implements WebFilter {

		@Override
		public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
			return chain.filter(exchange);
		}

	}

}
