package io.github.nyszyedel.securityinspector;

/**
 * One rule from {@code authorizeHttpRequests}, for example {@code requestMatchers("/admin/**").hasRole("ADMIN")}.
 *
 * @param requestMatcher description of the request matcher, for example {@code PathPattern [/admin/**]}
 * @param access what the rule requires, for example {@code hasRole('ADMIN')} or {@code permitAll}
 */
public record AuthorizationRuleDescription(String requestMatcher, String access) {
}
