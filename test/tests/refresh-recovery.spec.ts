import { expect, test } from '@playwright/test'
import type Keycloak from '../../lib/keycloak.js'

test('recovers from a refresh attempted before initialization', async ({ page, baseURL }) => {
  const appUrl = new URL(baseURL!)
  const tokenUrl = new URL('/realms/test/protocol/openid-connect/token', appUrl)
  const payload = Buffer.from(JSON.stringify({ sub: 'test-user', iat: Math.floor(Date.now() / 1000) })).toString('base64url')
  let refreshRequests = 0
  await page.route(tokenUrl.toString(), async route => {
    refreshRequests++
    await route.fulfill({ json: { access_token: `e30.${payload}.`, refresh_token: `e30.${payload}.`, token_type: 'Bearer' } })
  })

  await page.goto(appUrl.toString())
  await page.waitForFunction(() => 'Keycloak' in globalThis)
  await page.evaluate((url) => {
    const globals = globalThis as typeof globalThis & { Keycloak: typeof Keycloak, keycloak: Keycloak }
    globals.keycloak = new globals.Keycloak({ url, realm: 'test', clientId: 'client' })
    globals.keycloak.refreshToken = 'stored-refresh-token'
  }, appUrl.origin)

  await expect(page.evaluate(() => (globalThis as typeof globalThis & { keycloak: Keycloak }).keycloak.updateToken(-1))).rejects.toThrow()

  const results = await page.evaluate(async () => {
    const { keycloak } = globalThis as typeof globalThis & { keycloak: Keycloak }
    await keycloak.init({ checkLoginIframe: false })
    keycloak.refreshToken = 'stored-refresh-token'
    return await Promise.all([keycloak.updateToken(-1), keycloak.updateToken(-1)])
  })

  expect(results).toEqual([true, true])
  expect(refreshRequests).toBe(1)
})

for (const { name, body, contentType, logout } of [
  { name: 'invalid_grant', body: '{"error":"invalid_grant"}', contentType: 'application/json', logout: true },
  { name: 'invalid_request', body: '{"error":"invalid_request"}', contentType: 'application/json', logout: false },
  { name: 'non-JSON response', body: '<html>Bad request</html>', contentType: 'text/html', logout: false }
]) {
  test(`handles a token refresh HTTP 400 with ${name}`, async ({ page, baseURL }) => {
    const appUrl = new URL(baseURL!)
    const tokenUrl = new URL('/realms/test/protocol/openid-connect/token', appUrl)
    const refreshTokens: string[] = []
    await page.route(tokenUrl.toString(), async route => {
      refreshTokens.push(new URLSearchParams(route.request().postData() ?? '').get('refresh_token') ?? '')
      if (refreshTokens.length === 1) {
        await route.fulfill({ status: 400, body, contentType })
      } else {
        const payload = Buffer.from(JSON.stringify({ sub: 'test-user', iat: Math.floor(Date.now() / 1000) })).toString('base64url')
        await route.fulfill({ json: { access_token: `e30.${payload}.`, refresh_token: `e30.${payload}.` } })
      }
    })

    await page.goto(appUrl.toString())
    await page.waitForFunction(() => 'Keycloak' in globalThis)
    const result = await page.evaluate(async ({ url, logout }) => {
      const { Keycloak } = globalThis as typeof globalThis & { Keycloak: typeof Keycloak }
      const keycloak = new Keycloak({ url, realm: 'test', clientId: 'client' })
      await keycloak.init({ checkLoginIframe: false })
      keycloak.token = 'stored-access-token'
      keycloak.refreshToken = 'stored-refresh-token'
      let logoutCalls = 0
      let refreshErrorCalls = 0
      keycloak.onAuthLogout = () => { logoutCalls++ }
      keycloak.onAuthRefreshError = () => { refreshErrorCalls++ }

      let responseBody
      try {
        await keycloak.updateToken(-1)
      } catch (error) {
        responseBody = await (error as { response: Response }).response.text()
      }

      const { token, refreshToken } = keycloak
      const recovered = logout ? undefined : await keycloak.updateToken(-1)
      return { token, refreshToken, logoutCalls, refreshErrorCalls, responseBody, recovered }
    }, { url: appUrl.origin, logout })

    expect(result).toEqual({
      token: logout ? undefined : 'stored-access-token',
      refreshToken: logout ? undefined : 'stored-refresh-token',
      logoutCalls: logout ? 1 : 0,
      refreshErrorCalls: 1,
      responseBody: body,
      recovered: logout ? undefined : true
    })
    expect(refreshTokens).toEqual(logout ? ['stored-refresh-token'] : ['stored-refresh-token', 'stored-refresh-token'])
  })
}
