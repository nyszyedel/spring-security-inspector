package io.github.nyszyedel.securityinspector;

import java.util.List;

import org.junit.jupiter.api.Test;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.tuple;

class UnreachableSecuredMethodsTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityInspectorAutoConfiguration.class));

	@Test
	void privateFinalAndStaticMethodsAreNotChecked() {
		this.contextRunner.withUserConfiguration(ClassProxies.class).run((context) -> {
			Orders orders = context.getBean(Orders.class);
			assertThatExceptionOfType(AuthenticationCredentialsNotFoundException.class).isThrownBy(orders::cancel);
			assertThat(orders.refund()).isEqualTo("refunded");

			SecurityFilterChainInspector inspector = context.getBean(SecurityFilterChainInspector.class);
			assertThat(inspector.securedMethods())
				.extracting(SecuredMethodDescription::method, SecuredMethodDescription::obstacle,
						(method) -> method.ignoredAnnotations().size())
				.containsExactly(tuple("audit()", "private", 1), tuple("cancel()", null, 0),
						tuple("count()", "static", 1), tuple("refund()", "final", 1), tuple("ship()", null, 0));
			assertThat(SecurityProblem.IGNORED_METHOD_SECURITY.find(inspector)).hasSize(3)
				.first()
				.asString()
				.startsWith("@PreAuthorize(\"hasRole('ADMIN')\") on orders.audit() is not checked. Spring checks it in a "
						+ "proxy, and a proxy never sees calls of a private method.");
		});
	}

	@Test
	void annotationsOfTheClassDoNotCountForStaticMethods() {
		this.contextRunner.withUserConfiguration(ClassProxies.class)
			.withBean("reports", Reports.class)
			.run((context) -> assertThat(methods(context.getBean(SecurityFilterChainInspector.class), "reports"))
				.extracting(SecuredMethodDescription::method)
				.containsExactly("daily()"));
	}

	@Test
	void findsAnnotationsBehindAProxyOfAnInterface() {
		this.contextRunner.withUserConfiguration(InterfaceProxies.class).run((context) -> {
			Payments payments = context.getBean(Payments.class);
			assertThat(payments).isNotInstanceOf(CardPayments.class);
			assertThatExceptionOfType(AuthenticationCredentialsNotFoundException.class).isThrownBy(payments::pay);

			assertThat(methods(context.getBean(SecurityFilterChainInspector.class), "payments")).singleElement()
				.satisfies((method) -> {
					assertThat(method.className()).isEqualTo(CardPayments.class.getName());
					assertThat(method.method()).isEqualTo("pay()");
					assertThat(method.obstacle()).isNull();
					assertThat(method.ignoredAnnotations()).isEmpty();
				});
		});
	}

	private static List<SecuredMethodDescription> methods(SecurityFilterChainInspector inspector, String beanName) {
		return inspector.securedMethods().stream().filter((method) -> method.beanName().equals(beanName)).toList();
	}

	static class Orders {

		@PreAuthorize("hasRole('ADMIN')")
		public void cancel() {
			audit();
		}

		@PreAuthorize("hasRole('ADMIN')")
		public final String refund() {
			return "refunded";
		}

		@PreAuthorize("hasRole('ADMIN')")
		void ship() {
		}

		@PreAuthorize("hasRole('ADMIN')")
		private void audit() {
		}

		@PreAuthorize("hasRole('ADMIN')")
		static int count() {
			return 0;
		}

	}

	@PreAuthorize("hasRole('ADMIN')")
	static class Reports {

		public static void main(String[] args) {
		}

		public void daily() {
		}

	}

	interface Payments {

		void pay();

	}

	static class CardPayments implements Payments {

		@Override
		@PreAuthorize("hasRole('ADMIN')")
		public final void pay() {
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableMethodSecurity(proxyTargetClass = true)
	static class ClassProxies {

		@Bean
		Orders orders() {
			return new Orders();
		}

	}

	@Configuration(proxyBeanMethods = false)
	@EnableMethodSecurity
	static class InterfaceProxies {

		@Bean
		Payments payments() {
			return new CardPayments();
		}

	}

}
