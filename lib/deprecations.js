/** @type {Set<string>} */
const emitted = new Set()

export const deprecationSettings = {
  throwErrors: false
}

/**
 * Warn once per code per page load by default.
 * Throw on every call when `deprecationSettings.throwErrors` is enabled.
 * @param {string} code Unique deprecation identifier (e.g. "KC-DEP-001").
 * @param {string} message Human-readable deprecation message.
 */
export function logDeprecation (code, message) {
  const formattedMessage = `[KEYCLOAK] ${code}: ${message}`
  if (deprecationSettings.throwErrors) {
    throw new Error(formattedMessage)
  }

  if (emitted.has(code)) {
    return
  }

  emitted.add(code)
  console.warn(formattedMessage)
}

/**
 * Replaces each listed method on the instance with a bound wrapper that
 * emits a deprecation warning when called with an unbound `this`.
 * @param {object} instance
 * @param {string} code
 * @param {string[]} methods
 */
export function deprecatedBoundMethods (instance, code, methods) {
  for (const name of methods) {
    const original = instance[name]
    instance[name] = function (...args) {
      if (this !== instance) {
        logDeprecation(
          `${code}:${name}`,
          `Calling '${name}()' without a bound 'this' is deprecated and will stop working in a future major version.`
        )
      }
      return original.apply(instance, args)
    }
  }
}
