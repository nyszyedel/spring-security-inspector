package io.github.nyszyedel.securityinspector;

import java.util.List;

/**
 * A bean method guarded by method security annotations such as {@code @PreAuthorize}.
 *
 * @param beanName name of the bean that declares the method
 * @param className fully qualified name of the bean's class
 * @param method method name with simple parameter type names, for example {@code deleteUser(Long)}
 * @param annotations the security annotations that apply, for example {@code @PreAuthorize("hasRole('ADMIN')")};
 *                    annotations on the class are listed for methods that have none of their own
 * @param ignoredAnnotations annotations that are not checked because the matching method security is not enabled,
 *                           for example {@code @Secured} without {@code @EnableMethodSecurity(securedEnabled = true)},
 *                           or because of the {@code obstacle}
 * @param obstacle modifier that keeps the proxy of the bean from checking the method: {@code private}, {@code final} or
 *                 {@code static}; {@code null} if there is none
 */
public record SecuredMethodDescription(String beanName, String className, String method, List<String> annotations,
		List<String> ignoredAnnotations, String obstacle) {

	/**
	 * Creates a description of a method that the proxy of the bean can check.
	 */
	public SecuredMethodDescription(String beanName, String className, String method, List<String> annotations,
			List<String> ignoredAnnotations) {
		this(beanName, className, method, annotations, ignoredAnnotations, null);
	}

}
