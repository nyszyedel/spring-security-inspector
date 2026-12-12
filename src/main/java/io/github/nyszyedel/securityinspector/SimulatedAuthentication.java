package io.github.nyszyedel.securityinspector;

import java.util.List;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

/**
 * The user of a simulated request.
 */
final class SimulatedAuthentication {

	private SimulatedAuthentication() {
	}

	/**
	 * @param authorities authorities of the user; empty for an anonymous user
	 * @return an authenticated user with these authorities, or an anonymous user
	 */
	static Authentication of(List<String> authorities) {
		if (authorities.isEmpty()) {
			return new AnonymousAuthenticationToken("simulation", "anonymousUser",
					AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
		}
		return UsernamePasswordAuthenticationToken.authenticated("user", null,
				AuthorityUtils.createAuthorityList(authorities));
	}

}
