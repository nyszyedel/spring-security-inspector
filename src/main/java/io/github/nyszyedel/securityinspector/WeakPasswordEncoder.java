package io.github.nyszyedel.securityinspector;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * A {@link PasswordEncoder} bean that stores new passwords in a way that attackers can reverse after a data leak.
 *
 * @param beanName name of the bean
 * @param encoder simple class name of the encoder, for example {@code NoOpPasswordEncoder}
 * @param reason why the encoder is weak
 */
public record WeakPasswordEncoder(String beanName, String encoder, String reason) {

	private static final int MINIMUM_BCRYPT_STRENGTH = 10;

	private static final String FAST_HASH = "hashes them so fast that attackers can try billions of passwords per second";

	private static final Map<String, String> REASONS = Map.of("NoOpPasswordEncoder", "stores them as plain text",
			"LdapShaPasswordEncoder", FAST_HASH, "Md4PasswordEncoder", FAST_HASH, "MessageDigestPasswordEncoder",
			FAST_HASH, "StandardPasswordEncoder", FAST_HASH);

	static List<WeakPasswordEncoder> find(ListableBeanFactory beanFactory) {
		List<WeakPasswordEncoder> weak = new ArrayList<>();
		beanFactory.getBeansOfType(PasswordEncoder.class).forEach((name, bean) -> {
			PasswordEncoder encoder = encoderForNewPasswords(bean);
			String reason = reason(encoder);
			if (reason != null) {
				weak.add(new WeakPasswordEncoder(name, encoder.getClass().getSimpleName(), reason));
			}
		});
		return weak;
	}

	/**
	 * A delegating encoder may still check old passwords with a weak encoder, which is how a migration works.
	 */
	private static PasswordEncoder encoderForNewPasswords(PasswordEncoder encoder) {
		if (encoder instanceof DelegatingPasswordEncoder
				&& PrivateFields.read(encoder, "passwordEncoderForEncode") instanceof PasswordEncoder delegate) {
			return delegate;
		}
		return encoder;
	}

	private static String reason(PasswordEncoder encoder) {
		// The default strength is stored as -1.
		if (encoder instanceof BCryptPasswordEncoder && PrivateFields.read(encoder, "strength") instanceof Integer strength
				&& strength > 0 && strength < MINIMUM_BCRYPT_STRENGTH) {
			return "uses BCrypt with strength %d, below the default of %d".formatted(strength, MINIMUM_BCRYPT_STRENGTH);
		}
		return REASONS.get(encoder.getClass().getSimpleName());
	}

	/**
	 * @return a log message that explains the problem and how to fix it
	 */
	public String message() {
		return ("PasswordEncoder '%s' does not protect new passwords: %s %s. Use "
				+ "PasswordEncoderFactories.createDelegatingPasswordEncoder(), it can still check old passwords if you "
				+ "set the old encoder with setDefaultPasswordEncoderForMatches.")
			.formatted(this.beanName, this.encoder, this.reason);
	}

}
