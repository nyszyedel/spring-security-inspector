package io.github.nyszyedel.securityinspector;

import java.util.List;

import jakarta.annotation.security.RolesAllowed;
import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.core.GrantedAuthorityDefaults;
import org.springframework.security.web.SecurityFilterChain;

import static io.github.nyszyedel.securityinspector.test.SecurityInspectorAssertions.assertThat;
import static org.assertj.core.api.Assertions.assertThat;

class MixedRolePrefixTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
		.withUserConfiguration(AdminRole.class);

	@Test
	void findsAnnotationsThatDoNotFitTheRules() {
		this.contextRunner.withBean("orders", OrderService.class).run((context) -> {
			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);

			assertThat(inspector.mixedRolePrefixes()).containsExactly(new MixedRolePrefix("ADMIN",
					List.of("hasAnyRole('ADMIN', 'OPS') for any request in chain 'chain'"),
					List.of("@PreAuthorize(\"hasAuthority('ADMIN')\") at orders.delete()")));
			assertThat(inspector).hasNoProblemsExcept(SecurityProblem.MIXED_ROLE_PREFIX);
			assertThat(inspector.mixedRolePrefixes().get(0).message())
				.startsWith("Role ADMIN is checked with and without the prefix ROLE_")
				.contains("These need ADMIN: @PreAuthorize(\"hasAuthority('ADMIN')\") at orders.delete().");
		});
	}

	@Test
	void knowsWhichAnnotationsAddThePrefix() {
		this.contextRunner.withBean("reports", ReportService.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).mixedRolePrefixes())
				.extracting(MixedRolePrefix::withoutPrefix)
				.containsExactly(List.of("@Secured({\"OPS\"}) at reports.secured()")));
	}

	@Test
	void acceptsChecksForBothAuthorities() {
		this.contextRunner.withBean("migration", MigrationService.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class)).hasNoProblems());
	}

	@Test
	void checksNothingIfTheApplicationChangesThePrefix() {
		this.contextRunner.withBean("orders", OrderService.class)
			.withBean(GrantedAuthorityDefaults.class, () -> new GrantedAuthorityDefaults(""))
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).mixedRolePrefixes())
				.isEmpty());
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebSecurity
	@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)
	static class AdminRole {

		@Bean
		SecurityFilterChain chain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests((requests) -> requests.anyRequest().hasAnyRole("ADMIN", "OPS")).build();
		}

	}

	static class OrderService {

		@PreAuthorize("hasAuthority('ADMIN')")
		public void delete() {
		}

		@PreAuthorize("hasAuthority('SCOPE_read')")
		public void read() {
		}

	}

	static class ReportService {

		@Secured("OPS")
		public void secured() {
		}

		@RolesAllowed("ADMIN")
		public void allowed() {
		}

	}

	static class MigrationService {

		@PreAuthorize("hasAnyAuthority('ADMIN', 'ROLE_ADMIN') or hasRole('OPS')")
		public void migrate() {
		}

	}

}
