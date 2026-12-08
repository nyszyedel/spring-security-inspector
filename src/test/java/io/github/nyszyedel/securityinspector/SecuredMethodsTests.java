package io.github.nyszyedel.securityinspector;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.util.List;

import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.Mockito.mock;

@ExtendWith(OutputCaptureExtension.class)
class SecuredMethodsTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class))
		.withUserConfiguration(ServicesConfiguration.class);

	@Test
	void listsAnnotatedMethodsSortedByBeanAndMethod() {
		assertThat(securedMethods()).extracting(SecuredMethodDescription::beanName, SecuredMethodDescription::method)
			.containsExactly(tuple("orderService", "cancel(Long)"),
					tuple("orderService", "find(Long)"),
					tuple("reportService", "daily()"),
					tuple("reportService", "export(String, int)"),
					tuple("userService", "delete(Long)"),
					tuple("userService", "promote(Long)"));
	}

	@Test
	void describesAnnotations() {
		assertThat(method("orderService", "find(Long)").annotations())
			.containsExactly("@PostAuthorize(\"returnObject.owner == authentication.name\")");
		assertThat(method("userService", "delete(Long)").annotations())
			.containsExactly("@PreAuthorize(\"hasRole('ADMIN')\")");
		assertThat(method("userService", "promote(Long)").annotations())
			.containsExactly("@Secured({\"ROLE_ADMIN\", \"ROLE_HR\"})");
		assertThat(method("orderService", "cancel(Long)").className()).isEqualTo(OrderService.class.getName());
	}

	@Test
	void methodsWithoutOwnAnnotationInheritClassAnnotations() {
		assertThat(method("reportService", "export(String, int)").annotations())
			.containsExactly("@RolesAllowed({\"ANALYST\"})");
		assertThat(method("reportService", "daily()").annotations()).containsExactly("@PermitAll");
	}

	@Test
	void readsComposedAnnotationsAndProxiedBeans() {
		this.contextRunner.withUserConfiguration(MethodSecurityConfiguration.class).run((context) -> {
			assertThat(context.getBean(UserService.class).getClass()).isNotEqualTo(UserService.class);
			assertThat(context.getBean(SecurityFilterChainInspector.class).securedMethods())
				.filteredOn((method) -> method.method().equals("cancel(Long)"))
				.singleElement()
				.satisfies((method) -> assertThat(method.annotations())
					.containsExactly("@PreAuthorize(\"hasRole('ADMIN')\")"));
		});
	}

	@Test
	void annotationsAreIgnoredWithoutMethodSecurity() {
		assertThat(method("userService", "delete(Long)").ignoredAnnotations())
			.containsExactly("@PreAuthorize(\"hasRole('ADMIN')\")");
	}

	@Test
	void securedAndJsr250AnnotationsNeedToBeEnabledSeparately() {
		this.contextRunner.withUserConfiguration(PrePostOnlyConfiguration.class).run((context) -> {
			List<SecuredMethodDescription> methods = context.getBean(SecurityFilterChainInspector.class)
				.securedMethods();
			assertThat(methods).filteredOn((method) -> !method.ignoredAnnotations().isEmpty())
				.extracting(SecuredMethodDescription::method)
				.containsExactly("daily()", "export(String, int)", "promote(Long)");
		});
	}

	@Test
	void nothingIsIgnoredWhenAllMethodSecurityIsEnabled() {
		this.contextRunner.withUserConfiguration(MethodSecurityConfiguration.class)
			.run((context) -> assertThat(context.getBean(SecurityFilterChainInspector.class).securedMethods())
				.allSatisfy((method) -> assertThat(method.ignoredAnnotations()).isEmpty()));
	}

	@Test
	void logsWarningForIgnoredAnnotationsWhenApplicationIsReady(CapturedOutput output) {
		this.contextRunner.withUserConfiguration(PrePostOnlyConfiguration.class).run((context) -> {
			context.publishEvent(mock(ApplicationReadyEvent.class));

			assertThat(output).contains("@Secured({\"ROLE_ADMIN\", \"ROLE_HR\"}) on userService.promote(Long) is not "
					+ "checked. Add @EnableMethodSecurity(securedEnabled = true) to a configuration class.")
				.contains("@RolesAllowed({\"ANALYST\"}) on reportService.export(String, int) is not checked. "
					+ "Add @EnableMethodSecurity(jsr250Enabled = true)")
				.doesNotContain("userService.delete(Long)");
		});
	}

	@Test
	void ignoredAnnotationWarningCanBeDisabled() {
		this.contextRunner.withPropertyValues("security-inspector.warn-ignored-method-security=false")
			.run((context) -> assertThat(context).doesNotHaveBean(IgnoredMethodSecurityLogger.class));
	}

	@Test
	void endpointReportsSecuredMethods() {
		this.contextRunner.withPropertyValues("management.endpoints.web.exposure.include=securityfilterchains")
			.run((context) -> assertThat(
					context.getBean(SecurityFilterChainsEndpoint.class).securityFilterChains().securedMethods())
				.hasSize(6));
	}

	private List<SecuredMethodDescription> securedMethods() {
		Object[] result = new Object[1];
		this.contextRunner
			.run((context) -> result[0] = context.getBean(SecurityFilterChainInspector.class).securedMethods());
		@SuppressWarnings("unchecked")
		List<SecuredMethodDescription> methods = (List<SecuredMethodDescription>) result[0];
		return methods;
	}

	private SecuredMethodDescription method(String beanName, String method) {
		return securedMethods().stream()
			.filter((candidate) -> candidate.beanName().equals(beanName) && candidate.method().equals(method))
			.findFirst()
			.orElseThrow();
	}

	@Retention(RetentionPolicy.RUNTIME)
	@PreAuthorize("hasRole('ADMIN')")
	@interface IsAdmin {

	}

	static class UserService {

		@PreAuthorize("hasRole('ADMIN')")
		public void delete(Long id) {
		}

		@Secured({ "ROLE_ADMIN", "ROLE_HR" })
		public void promote(Long id) {
		}

		public void find(Long id) {
		}

	}

	static class OrderService {

		@PostAuthorize("returnObject.owner == authentication.name")
		public Object find(Long id) {
			return null;
		}

		@IsAdmin
		public void cancel(Long id) {
		}

	}

	@RolesAllowed("ANALYST")
	static class ReportService {

		public void export(String format, int days) {
		}

		@PermitAll
		public void daily() {
		}

		void internal() {
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class ServicesConfiguration {

		@Bean
		UserService userService() {
			return new UserService();
		}

		@Bean
		OrderService orderService() {
			return new OrderService();
		}

		@Bean
		ReportService reportService() {
			return new ReportService();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)
	static class MethodSecurityConfiguration {

	}

	@Configuration(proxyBeanMethods = false)
	@EnableMethodSecurity
	static class PrePostOnlyConfiguration {

	}

}
