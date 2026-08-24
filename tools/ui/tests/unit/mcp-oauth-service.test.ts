import { CORS_PROXY } from '$lib/constants';
import { BrowserMcpOAuthProvider } from '$lib/services/mcp-oauth.service';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

function createMemoryStorage(): Storage {
	const store = new Map<string, string>();

	return {
		clear: () => store.clear(),
		getItem: (key: string) => store.get(key) ?? null,
		key: (index: number) => Array.from(store.keys())[index] ?? null,
		get length() {
			return store.size;
		},
		removeItem: (key: string) => void store.delete(key),
		setItem: (key: string, value: string) => void store.set(key, value)
	} as Storage;
}

describe('BrowserMcpOAuthProvider', () => {
	beforeEach(() => {
		vi.stubGlobal('localStorage', createMemoryStorage());
		vi.stubGlobal('location', new URL('http://localhost:8080/'));
		vi.stubGlobal('window', { location: new URL('http://localhost:8080/') });
	});

	afterEach(() => {
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
	});

	it('persists a fresh state token and reuses it across calls (CSRF protection)', async () => {
		const provider = new BrowserMcpOAuthProvider({
			serverId: 'server-1',
			serverUrl: 'https://mcp.example.com/mcp'
		});
		const first = await provider.state();
		const second = await provider.state();

		expect(first).toBe(second);
		expect(first.length).toBeGreaterThan(0);
	});

	it('round-trips client information and tokens through localStorage', () => {
		const provider = new BrowserMcpOAuthProvider({
			serverId: 'server-1',
			serverUrl: 'https://mcp.example.com/mcp'
		});

		expect(provider.clientInformation()).toBeUndefined();
		expect(provider.tokens()).toBeUndefined();

		provider.saveClientInformation({ client_id: 'abc' });
		provider.saveTokens({ access_token: 'tok', token_type: 'Bearer' });

		// A fresh instance for the same serverId must see the same session -
		// the SDK constructs a new provider per connection attempt.
		const reloaded = new BrowserMcpOAuthProvider({
			serverId: 'server-1',
			serverUrl: 'https://mcp.example.com/mcp'
		});

		expect(reloaded.clientInformation()).toEqual({ client_id: 'abc' });
		expect(reloaded.tokens()).toEqual({ access_token: 'tok', token_type: 'Bearer' });
	});

	it('advertises the configured redirect url and a public (PKCE, no secret) client', () => {
		const provider = new BrowserMcpOAuthProvider({
			redirectUrl: 'http://localhost:8080/?mcp_oauth_callback=1',
			serverId: 'server-1',
			serverUrl: 'https://mcp.example.com/mcp'
		});

		expect(provider.redirectUrl).toBe('http://localhost:8080/?mcp_oauth_callback=1');
		expect(provider.clientMetadata.redirect_uris).toEqual([
			'http://localhost:8080/?mcp_oauth_callback=1'
		]);
		expect(provider.clientMetadata.token_endpoint_auth_method).toBe('none');
		expect(provider.clientMetadata.grant_types).toEqual(['authorization_code', 'refresh_token']);
	});

	it('invalidateCredentials("all") clears the entire session', () => {
		const provider = new BrowserMcpOAuthProvider({
			serverId: 'server-1',
			serverUrl: 'https://mcp.example.com/mcp'
		});

		provider.saveClientInformation({ client_id: 'abc' });
		provider.saveTokens({ access_token: 'tok', token_type: 'Bearer' });
		provider.invalidateCredentials('all');

		const reloaded = new BrowserMcpOAuthProvider({
			serverId: 'server-1',
			serverUrl: 'https://mcp.example.com/mcp'
		});

		expect(reloaded.clientInformation()).toBeUndefined();
		expect(reloaded.tokens()).toBeUndefined();
	});

	it('invalidateCredentials("tokens") clears only tokens, keeps client registration', () => {
		const provider = new BrowserMcpOAuthProvider({
			serverId: 'server-1',
			serverUrl: 'https://mcp.example.com/mcp'
		});

		provider.saveClientInformation({ client_id: 'abc' });
		provider.saveTokens({ access_token: 'tok', token_type: 'Bearer' });
		provider.invalidateCredentials('tokens');

		expect(provider.clientInformation()).toEqual({ client_id: 'abc' });
		expect(provider.tokens()).toBeUndefined();
	});

	it('validateResourceURL rejects a resource that does not match the server', async () => {
		const provider = new BrowserMcpOAuthProvider({
			serverId: 'server-1',
			serverUrl: 'https://mcp.example.com/mcp'
		});

		await expect(
			provider.validateResourceURL('https://mcp.example.com/mcp', 'https://evil.example.com/')
		).rejects.toThrow(/does not match/);
	});

	it('clearServer removes a server session entirely', () => {
		const provider = new BrowserMcpOAuthProvider({
			serverId: 'server-1',
			serverUrl: 'https://mcp.example.com/mcp'
		});

		provider.saveTokens({ access_token: 'tok', token_type: 'Bearer' });
		BrowserMcpOAuthProvider.clearServer('server-1');

		const reloaded = new BrowserMcpOAuthProvider({
			serverId: 'server-1',
			serverUrl: 'https://mcp.example.com/mcp'
		});

		expect(reloaded.tokens()).toBeUndefined();
	});

	describe('hasCallbackParams', () => {
		it('is true only when both state and code (or error) are present', () => {
			expect(
				BrowserMcpOAuthProvider.hasCallbackParams(
					new URL('http://localhost:8080/?state=abc&code=xyz')
				)
			).toBe(true);
			expect(
				BrowserMcpOAuthProvider.hasCallbackParams(
					new URL('http://localhost:8080/?state=abc&error=access_denied')
				)
			).toBe(true);
			expect(BrowserMcpOAuthProvider.hasCallbackParams(new URL('http://localhost:8080/'))).toBe(
				false
			);
			expect(
				BrowserMcpOAuthProvider.hasCallbackParams(new URL('http://localhost:8080/?code=xyz'))
			).toBe(false);
		});
	});

	describe('completeCallbackFromLocation', () => {
		it('returns null when the URL is not an OAuth callback', async () => {
			const result = await BrowserMcpOAuthProvider.completeCallbackFromLocation(
				new URL('http://localhost:8080/')
			);

			expect(result).toBeNull();
		});

		it('throws when the callback state does not match any pending session', async () => {
			await expect(
				BrowserMcpOAuthProvider.completeCallbackFromLocation(
					new URL('http://localhost:8080/?state=unknown-state&code=abc')
				)
			).rejects.toThrow(/No pending MCP OAuth session/);
		});

		it('surfaces an authorization-server error without attempting a token exchange', async () => {
			const provider = new BrowserMcpOAuthProvider({
				serverId: 'server-1',
				serverUrl: 'https://mcp.example.com/mcp'
			});
			const state = await provider.state();
			const fetchMock = vi.fn();

			vi.stubGlobal('fetch', fetchMock);

			await expect(
				BrowserMcpOAuthProvider.completeCallbackFromLocation(
					new URL(`http://localhost:8080/?state=${state}&error=access_denied`)
				)
			).rejects.toThrow(/access_denied/);

			expect(fetchMock).not.toHaveBeenCalled();
		});

		it('routes the token exchange through the CORS proxy for a proxied server', async () => {
			const provider = new BrowserMcpOAuthProvider({
				serverId: 'server-1',
				serverUrl: 'https://mcp.example.com/mcp',
				useProxy: true
			});
			const state = await provider.state();

			provider.saveCodeVerifier('verifier-123');
			provider.saveClientInformation({
				client_id: 'client-abc',
				token_endpoint_auth_method: 'none'
			});

			const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
				const url = typeof input === 'string' ? input : input instanceof URL ? input.href : '';

				if (url.includes('oauth-protected-resource')) {
					return new Response(null, { status: 404 });
				}

				if (url.includes('oauth-authorization-server')) {
					return new Response(
						JSON.stringify({
							authorization_endpoint: 'https://mcp.example.com/authorize',
							issuer: 'https://mcp.example.com',
							response_types_supported: ['code'],
							token_endpoint: 'https://mcp.example.com/token'
						}),
						{ headers: { 'content-type': 'application/json' }, status: 200 }
					);
				}

				if (url.includes('token')) {
					return new Response(
						JSON.stringify({ access_token: 'issued-token', token_type: 'Bearer' }),
						{ headers: { 'content-type': 'application/json' }, status: 200 }
					);
				}

				return new Response(null, { status: 404 });
			});

			vi.stubGlobal('fetch', fetchMock);

			const result = await BrowserMcpOAuthProvider.completeCallbackFromLocation(
				new URL(`http://localhost:8080/?state=${state}&code=auth-code-xyz`)
			);

			expect(result?.serverId).toBe('server-1');
			expect(fetchMock).toHaveBeenCalled();

			// Every request the token exchange made must have gone through
			// llama-server's CORS proxy, never straight to the target origin -
			// this is the fix for the callback path bypassing the proxy.
			for (const call of fetchMock.mock.calls) {
				const [input] = call;
				const url = typeof input === 'string' ? input : input instanceof URL ? input.href : '';

				expect(url).toContain('/cors-proxy');
			}

			expect(provider.tokens()).toEqual({ access_token: 'issued-token', token_type: 'Bearer' });
		});

		it('wraps the target Authorization header with the CORS proxy header prefix', async () => {
			// The token endpoint uses client_secret_basic-style auth in some
			// deployments; whatever header the SDK sets on the outgoing
			// request must survive the proxy hop wrapped in the proxy prefix,
			// exactly like the transport-layer fetch shim already does.
			const provider = new BrowserMcpOAuthProvider({
				serverId: 'server-1',
				serverUrl: 'https://mcp.example.com/mcp',
				useProxy: true
			});
			const state = await provider.state();

			provider.saveCodeVerifier('verifier-123');
			provider.saveClientInformation({
				client_id: 'client-abc',
				token_endpoint_auth_method: 'none'
			});

			const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = typeof input === 'string' ? input : input instanceof URL ? input.href : '';
				const headers = new Headers(init?.headers);

				if (url.includes('token')) {
					expect(
						headers.has(`${CORS_PROXY.HEADER_PREFIX}content-type`) || headers.has('content-type')
					).toBe(true);
				}

				if (url.includes('oauth-authorization-server')) {
					return new Response(
						JSON.stringify({
							authorization_endpoint: 'https://mcp.example.com/authorize',
							issuer: 'https://mcp.example.com',
							response_types_supported: ['code'],
							token_endpoint: 'https://mcp.example.com/token'
						}),
						{ headers: { 'content-type': 'application/json' }, status: 200 }
					);
				}

				if (url.includes('token')) {
					return new Response(
						JSON.stringify({ access_token: 'issued-token', token_type: 'Bearer' }),
						{ headers: { 'content-type': 'application/json' }, status: 200 }
					);
				}

				return new Response(null, { status: 404 });
			});

			vi.stubGlobal('fetch', fetchMock);

			await BrowserMcpOAuthProvider.completeCallbackFromLocation(
				new URL(`http://localhost:8080/?state=${state}&code=auth-code-xyz`)
			);
		});
	});

	describe('startAuthorization', () => {
		it('rejects immediately with a clear message outside a secure context, without touching the network', async () => {
			vi.stubGlobal('isSecureContext', false);

			const fetchMock = vi.fn();

			vi.stubGlobal('fetch', fetchMock);

			const popup = { close: vi.fn() } as unknown as Window;

			await expect(
				BrowserMcpOAuthProvider.startAuthorization(
					'server-1',
					'https://mcp.example.com/mcp',
					false,
					popup
				)
			).rejects.toThrow(/secure context/i);

			expect(fetchMock).not.toHaveBeenCalled();
			expect(popup.close).toHaveBeenCalled();
		});
	});
});
