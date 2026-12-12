package io.github.nyszyedel.securityinspector;

import java.lang.reflect.Field;

import org.springframework.util.ReflectionUtils;

/**
 * Reads fields that Spring Security keeps private.
 */
final class PrivateFields {

	private PrivateFields() {
	}

	/**
	 * @param target object to read from
	 * @param name field name, also searched in superclasses
	 * @return the field's value, or {@code null} if there is no such field
	 */
	static Object read(Object target, String name) {
		Field field = ReflectionUtils.findField(target.getClass(), name);
		if (field == null) {
			return null;
		}
		ReflectionUtils.makeAccessible(field);
		return ReflectionUtils.getField(field, target);
	}

}
