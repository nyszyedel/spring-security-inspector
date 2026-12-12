package io.github.nyszyedel.securityinspector.strings;

import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.nyszyedel.securityinspector.AuthorizationRuleDescription;
import io.github.nyszyedel.securityinspector.SecurityFilterChainInspector;
import io.github.nyszyedel.securityinspector.SecurityRequestSimulation;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
class StringMatchersTests {

	@Autowired
	private SecurityFilterChainInspector inspector;

	@Test
	void findsChainShadowedByEarlierChain() {
		assertThat(this.inspector.shadowedChains()).singleElement().satisfies((shadowed) -> {
			assertThat(shadowed.chain().beanName()).isEqualTo("adminChain");
			assertThat(shadowed.pattern()).isEqualTo("/api/admin/**");
			assertThat(shadowed.shadowedBy().beanName()).isEqualTo("apiChain");
		});
	}

	@Test
	void simulatesRequestsAgainstMatchingChain() {
		SecurityRequestSimulation anonymousProducts = this.inspector.simulate("GET", "/api/products", List.of());
		SecurityRequestSimulation anonymousOrders = this.inspector.simulate("POST", "/api/orders", List.of());
		SecurityRequestSimulation userOrders = this.inspector.simulate("POST", "/api/orders", List.of("ROLE_USER"));
		SecurityRequestSimulation publicPage = this.inspector.simulate("GET", "/public/about", List.of());

		assertThat(anonymousProducts.chain().beanName()).isEqualTo("apiChain");
		assertThat(anonymousProducts.granted()).isTrue();
		assertThat(anonymousOrders.granted()).isFalse();
		assertThat(userOrders.granted()).isTrue();
		assertThat(publicPage.chain().beanName()).isEqualTo("defaultChain");
		assertThat(publicPage.granted()).isTrue();
	}

	@Test
	void describesRulesWithTheirAccess() {
		List<AuthorizationRuleDescription> rules = this.inspector.describe().get(2).authorizationRules();

		assertThat(rules).extracting(AuthorizationRuleDescription::access).containsExactly("permitAll", "authenticated");
		assertThat(rules.get(0).requestMatcher()).contains("/public/**");
	}

}
