import { expect } from '@playwright/test'
import { createTestBed, test } from '../support/testbed.ts'
import type Keycloak from '../../lib/keycloak.js'
import type { KeycloakInitOptions } from '../../lib/keycloak.js'

test('refreshes a token', async ({ page, appUrl, authServerUrl }) => {
  const { executor } = await createTestBed(page, { appUrl, authServerUrl })
  const initOptions = executor.defaultInitOptions()
  // Initially, no user should be authenticated and refreshing the token should fail.
  await executor.navigateToApp()
  expect(await executor.initializeAdapter(initOptions)).toBe(false)
  await expect(executor.updateToken(9999)).rejects.toThrow('Unable to update token, no refresh token available.')
  await executor.login()
  await executor.submitLoginForm()
  // After triggering a login, the user should be authenticated and refreshing the token should succeed.
  expect(await executor.initializeAdapter(initOptions)).toBe(true)
  expect(await executor.updateToken(9999)).toBe(true)
})

test('refreshes a token with login iframe disabled', async ({ page, appUrl, authServerUrl }) => {
  const { executor } = await createTestBed(page, { appUrl, authServerUrl })
  const initOptions: KeycloakInitOptions = { ...executor.defaultInitOptions(), checkLoginIframe: false }
  // Initially, no user should be authenticated and refreshing the token should fail.
  await executor.navigateToApp()
  expect(await executor.initializeAdapter(initOptions)).toBe(false)
  await expect(executor.updateToken(9999)).rejects.toThrow('Unable to update token, no refresh token available.')
  await executor.login()
  await executor.submitLoginForm()
  // After triggering a login, the user should be authenticated and refreshing the token should succeed.
  expect(await executor.initializeAdapter(initOptions)).toBe(true)
  expect(await executor.updateToken(9999)).toBe(true)
})

test('refreshes a token only if outside of expiry', async ({ page, appUrl, authServerUrl }) => {
  const { executor, updateRealm } = await createTestBed(page, { appUrl, authServerUrl })
  const initOptions = executor.defaultInitOptions()
  await updateRealm({ accessTokenLifespan: 35 })
  // Initially, no user should be authenticated.
  await executor.navigateToApp()
  expect(await executor.initializeAdapter(initOptions)).toBe(false)
  await executor.login()
  await executor.submitLoginForm()
  // After triggering a login, the user should be authenticated.
  expect(await executor.initializeAdapter(initOptions)).toBe(true)
  // The token should be refreshed if it is outside of expiry.
  expect(await executor.updateToken(30)).toBe(false)
  await executor.addTimeSkew(-5)
  expect(await executor.updateToken(30)).toBe(true)
})

test('gets a token that is refreshed only if outside of expiry', async ({ page, appUrl, authServerUrl }) => {
  const { executor, updateRealm } = await createTestBed(page, { appUrl, authServerUrl })
  const initOptions = executor.defaultInitOptions()
  await updateRealm({ accessTokenLifespan: 30 })
  // Initially, no user should be authenticated and getting a token should fail.
  await executor.navigateToApp()
  expect(await executor.initializeAdapter(initOptions)).toBe(false)
  await expect(executor.getToken()).rejects.toThrow('Unable to update token, no refresh token available.')
  await executor.login()
  await executor.submitLoginForm()
  // After triggering a login, the user should be authenticated.
  expect(await executor.initializeAdapter(initOptions)).toBe(true)
  const initialToken = await executor.token()
  // The same token should be returned as long as it is within expiry.
  expect(await executor.getToken()).toBe(initialToken)
  // A refreshed token should be returned every time it is outside of expiry.
  await executor.addTimeSkew(-30)
  const refreshedToken = await executor.getToken()
  expect(refreshedToken).not.toBe(initialToken)
  expect(refreshedToken).toBe(await executor.token())
  await executor.addTimeSkew(-30)
  expect(await executor.getToken()).not.toBe(refreshedToken)
})

test('gets the same refreshed token for concurrent calls', async ({ page, appUrl, authServerUrl }) => {
  const { executor } = await createTestBed(page, { appUrl, authServerUrl })
  const initOptions = executor.defaultInitOptions()
  await executor.navigateToApp()
  expect(await executor.initializeAdapter(initOptions)).toBe(false)
  await executor.login()
  await executor.submitLoginForm()
  expect(await executor.initializeAdapter(initOptions)).toBe(true)
  const initialToken = await executor.token()
  let refreshRequestCount = 0

  page.on('request', (request) => {
    if (request.postData()?.includes('grant_type=refresh_token')) {
      refreshRequestCount++
    }
  })

  await executor.addTimeSkew(-9999)
  const [firstToken, secondToken] = await page.evaluate(async () => {
    const keycloak = (globalThis as any).keycloak as Keycloak
    return await Promise.all([keycloak.getToken(), keycloak.getToken()])
  })
  expect(refreshRequestCount).toBe(1)
  expect(firstToken).not.toBe(initialToken)
  expect(secondToken).toBe(firstToken)
})

test('fails getting a token if it cannot be refreshed', async ({ page, appUrl, authServerUrl }) => {
  const { executor } = await createTestBed(page, { appUrl, authServerUrl })
  const initOptions = executor.defaultInitOptions()
  await executor.navigateToApp()
  expect(await executor.initializeAdapter(initOptions)).toBe(false)
  await executor.login()
  await executor.submitLoginForm()
  expect(await executor.initializeAdapter(initOptions)).toBe(true)
  const initialToken = await executor.token()
  await executor.addTimeSkew(-9999)
  await page.route('**/protocol/openid-connect/token', async (route) => {
    await route.fulfill({ status: 500 })
  })
  // The error of the failed refresh should be passed on as is and the current token should be kept.
  const status = await page.evaluate(async () => {
    const keycloak = (globalThis as any).keycloak as Keycloak
    try {
      await keycloak.getToken()
    } catch (error) {
      return (error as { response: Response }).response.status
    }
  })
  expect(status).toBe(500)
  expect(await executor.token()).toBe(initialToken)
  await page.route('**/protocol/openid-connect/token', async (route) => {
    await route.abort()
  })
  await expect(executor.getToken()).rejects.toThrow()
})

test('fails getting a token if the refresh does not return one', async ({ page, appUrl, authServerUrl }) => {
  const { executor } = await createTestBed(page, { appUrl, authServerUrl })
  const initOptions = executor.defaultInitOptions()
  await executor.navigateToApp()
  expect(await executor.initializeAdapter(initOptions)).toBe(false)
  await executor.login()
  await executor.submitLoginForm()
  expect(await executor.initializeAdapter(initOptions)).toBe(true)
  await executor.addTimeSkew(-9999)
  // Simulate a server that answers the refresh without an access token.
  await page.route('**/protocol/openid-connect/token', async (route) => {
    await route.fulfill({ json: {} })
  })
  await expect(executor.getToken()).rejects.toThrow('Not authenticated')
})
