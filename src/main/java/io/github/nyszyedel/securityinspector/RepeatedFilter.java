package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/**
 * A filter of the application that is part of a filter chain and also a bean. Spring runs such beans for every request,
 * besides the filter chain, so the filter runs twice or for requests it was not meant for.
 *
 * @param beanName name of the filter bean
 * @param chains filter chains the filter is part of
 * @param otherChains filter chains the filter is not part of, although it runs for their requests
 * @param twice whether the filter runs twice for the requests of its own chains; a {@code OncePerRequestFilter} does not
 */
public record RepeatedFilter(String beanName, List<String> chains, List<String> otherChains, boolean twice) {

	/**
	 * @param filterBeans filters by bean name that also run outside of the filter chains
	 * @param filtersOfChains filters of each filter chain, in the order of the descriptions
	 */
	static <T> List<RepeatedFilter> find(Map<String, T> filterBeans, List<? extends List<? extends T>> filtersOfChains,
			List<SecurityFilterChainDescription> descriptions, Predicate<T> oncePerRequest) {
		List<RepeatedFilter> repeated = new ArrayList<>();
		filterBeans.forEach((beanName, filter) -> {
			List<String> chains = new ArrayList<>();
			List<String> otherChains = new ArrayList<>();
			for (int i = 0; i < filtersOfChains.size(); i++) {
				boolean contained = filtersOfChains.get(i).stream().anyMatch((candidate) -> candidate == filter);
				(contained ? chains : otherChains).add(name(descriptions.get(i)));
			}
			boolean twice = !oncePerRequest.test(filter);
			if (isOwn(filter) && !chains.isEmpty() && (twice || !otherChains.isEmpty())) {
				repeated.add(new RepeatedFilter(beanName, chains, otherChains, twice));
			}
		});
		return repeated;
	}

	private static boolean isOwn(Object filter) {
		return !filter.getClass().getName().startsWith("org.springframework.");
	}

	private static String name(SecurityFilterChainDescription chain) {
		return (chain.beanName() != null) ? "'" + chain.beanName() + "'" : String.valueOf(chain.order());
	}

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		List<String> effects = new ArrayList<>();
		if (this.twice) {
			effects.add("twice for the requests of chain " + String.join(", ", this.chains));
		}
		if (!this.otherChains.isEmpty()) {
			effects.add("for the requests of chain " + String.join(", ", this.otherChains));
		}
		return ("Filter '%s' is part of chain %s, but it is also a bean, and Spring runs filter beans for every request. "
				+ "So it runs %s. Create the filter in the method that builds the chain instead of declaring it as a bean. "
				+ "A servlet filter can stay a bean with a FilterRegistrationBean that calls setEnabled(false).")
			.formatted(this.beanName, String.join(", ", this.chains), String.join(" and ", effects));
	}

}
