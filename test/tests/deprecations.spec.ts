import { expect } from '@playwright/test'
import type Keycloak from '../../lib/keycloak.d.ts'
import { createTestBed, test } from '../support/testbed.ts'

test('warns once about an unbound method call and still runs it', async ({ page, appUrl, authServerUrl }) => {
  const { executor } = await createTestBed(page, { appUrl, authServerUrl })
  await executor.navigateToApp()
  await executor.instantiateAdapter()
  const results = await page.evaluate(() => {
    const { hasRealmRole } = (globalThis as any).keycloak as Keycloak
    return [hasRealmRole('user'), hasRealmRole('user')]
  })
  expect(results).toEqual([false, false])
  expect(executor.consoleMessages().filter((message) => message.text().includes('KC-DEP-003:hasRealmRole'))).toHaveLength(1)
})

test('throws on every unbound init call until the setting is disabled', async ({ page, appUrl, authServerUrl }) => {
  const { executor } = await createTestBed(page, { appUrl, authServerUrl })
  await executor.navigateToApp()
  await executor.instantiateAdapter()
  const setThrowOnDeprecations = (enabled: boolean) => page.evaluate((enabled) => {
    const adapter = (globalThis as any).Keycloak as typeof Keycloak
    adapter.throwOnDeprecations = enabled
  }, enabled)
  const unboundInit = () => page.evaluate(() => {
    const { init } = (globalThis as any).keycloak as Keycloak
    return init({ checkLoginIframe: false })
  })
  const message = "[KEYCLOAK] KC-DEP-003:init: Calling 'init()' without a bound 'this' is deprecated and will stop working in a future major version."
  const warnings = () => executor.consoleMessages().filter(entry => entry.type() === 'warning' && entry.text() === message)

  await setThrowOnDeprecations(true)
  await expect(unboundInit()).rejects.toThrow(message)
  await expect(unboundInit()).rejects.toThrow(message)
  expect(await page.evaluate(() => ((globalThis as any).keycloak as Keycloak).didInitialize)).toBe(false)
  expect(warnings()).toHaveLength(0)

  await setThrowOnDeprecations(false)
  expect(await unboundInit()).toBe(false)
  expect(warnings()).toHaveLength(1)
})
