/**
 * BrowserMcpOAuthProvider - browser-local OAuth provider for remote MCP servers.
 *
 * The MCP SDK (`auth()` in `@modelcontextprotocol/sdk/client/auth.js`) owns the
 * OAuth protocol details (discovery, PKCE, dynamic client registration, token
 * exchange/refresh). This provider only persists the session material needed
 * across the browser redirect to the authorization server and back, and lets
 * the MCP transport-layer fetch shim in mcp.service.ts route every request
 * through llama-server's CORS proxy when the server is configured to use it.
 */

import { auth, type OAuthClientProvider } from '@modelcontextprotocol/sdk/client/auth.js';
import type {
	OAuthClientInformationMixed,
	OAuthClientMetadata,
	OAuthTokens
} from '@modelcontextprotocol/sdk/shared/auth.js';
import { checkResourceAllowed } from '@modelcontextprotocol/sdk/shared/auth-utils.js';
import {
	DEFAULT_CLIENT_VERSION,
	MCP_CLIENT_NAME,
	MCP_OAUTH_LOCALSTORAGE_KEY,
	MCP_OAUTH_STATUS_LOCALSTORAGE_KEY
} from '$lib/constants';
import { buildProxiedHeaders, buildProxiedUrl, getAuthHeaders } from '$lib/utils';

const OAUTH_CALLBACK_MARKER_PARAM = 'mcp_oauth_callback';
const OAUTH_CODE_PARAM = 'code';
const OAUTH_ERROR_PARAM = 'error';
const OAUTH_STATE_PARAM = 'state';
const OAUTH_STATUS_EVENT = 'mcp-oauth-status';

let interactiveAuthorizationWindow: Window | null = null;

// Guards completeCallbackFromLocation against running the same authorization
// code through the (single-use) token exchange twice - e.g. if the redirect
// page's onMount fires more than once (a service-worker-triggered reload
// racing the callback). Keyed by state since that's the one value both a
// legitimate re-entry and a genuine duplicate call have in common.
const inFlightCallbacksByState = new Map<string, Promise<McpOAuthCallbackResult | null>>();
// States that were claimed and consumed (successfully or not) by this window,
// so a later duplicate call for the same state - past the inFlight map above,
// e.g. a second onMount after the first exchange already finished - resolves
// to null instead of throwing "no pending session" as if it were a genuinely
// unrecognized callback.
const consumedStates = new Set<string>();

type StoredMcpOAuthSession = {
	serverId: string;
	serverUrl: string;
	redirectUrl: string;
	returnUrl: string;
	useProxy: boolean;
	state?: string;
	codeVerifier?: string;
	clientInformation?: OAuthClientInformationMixed;
	tokens?: OAuthTokens;
	createdAt: number;
};

type StoredMcpOAuthState = {
	sessions: Record<string, StoredMcpOAuthSession>;
};

export type McpOAuthCallbackResult = {
	serverId: string;
	serverUrl: string;
	returnUrl: string;
};

export type McpOAuthProviderOptions = {
	serverId: string;
	serverUrl: string;
	useProxy?: boolean;
	redirectUrl?: string;
	returnUrl?: string;
};

export type McpOAuthStatus = {
	phase: 'redirecting' | 'complete' | 'error';
	serverId: string;
	serverUrl: string;
	authorizationUrl?: string;
	message?: string;
	timestamp: number;
};

function isStorageAvailable(): boolean {
	return typeof localStorage !== 'undefined';
}

function getDefaultRedirectUrl(): string {
	const location = globalThis.location;
	const url = new URL(location.href);

	url.search = '';
	url.hash = '';
	url.searchParams.set(OAUTH_CALLBACK_MARKER_PARAM, '1');

	return url.href;
}

function getDefaultReturnUrl(): string {
	return globalThis.location.href;
}

function createStateToken(): string {
	if (globalThis.crypto?.randomUUID) {
		return globalThis.crypto.randomUUID();
	}

	const bytes = new Uint8Array(32);

	globalThis.crypto?.getRandomValues(bytes);

	return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function loadState(): StoredMcpOAuthState {
	if (!isStorageAvailable()) {
		return { sessions: {} };
	}

	try {
		const raw = localStorage.getItem(MCP_OAUTH_LOCALSTORAGE_KEY);
		const parsed = raw ? JSON.parse(raw) : undefined;

		if (parsed && typeof parsed === 'object' && parsed.sessions) {
			return parsed as StoredMcpOAuthState;
		}
	} catch (error) {
		console.warn('[MCP OAuth] Failed to parse stored OAuth state:', error);
	}

	return { sessions: {} };
}

function saveState(state: StoredMcpOAuthState): void {
	if (!isStorageAvailable()) {
		return;
	}

	localStorage.setItem(MCP_OAUTH_LOCALSTORAGE_KEY, JSON.stringify(state));
}

function publishStatus(status: McpOAuthStatus): void {
	if (isStorageAvailable()) {
		localStorage.setItem(MCP_OAUTH_STATUS_LOCALSTORAGE_KEY, JSON.stringify(status));
	}

	globalThis.dispatchEvent?.(new CustomEvent(OAUTH_STATUS_EVENT, { detail: status }));
}

function clearStatus(): void {
	if (isStorageAvailable()) {
		localStorage.removeItem(MCP_OAUTH_STATUS_LOCALSTORAGE_KEY);
	}
}

function readSession(serverId: string): StoredMcpOAuthSession | undefined {
	return loadState().sessions[serverId];
}

function writeSession(
	serverId: string,
	update: Partial<StoredMcpOAuthSession>
): StoredMcpOAuthSession {
	const state = loadState();
	const previous = state.sessions[serverId];
	const base: StoredMcpOAuthSession =
		previous ??
		({
			createdAt: Date.now(),
			redirectUrl: update.redirectUrl ?? getDefaultRedirectUrl(),
			returnUrl: update.returnUrl ?? getDefaultReturnUrl(),
			serverId,
			serverUrl: update.serverUrl ?? '',
			useProxy: update.useProxy ?? false
		} as StoredMcpOAuthSession);
	const next: StoredMcpOAuthSession = {
		...base,
		...update,
		serverId
	};

	state.sessions[serverId] = next;
	saveState(state);

	return next;
}

function deleteSession(serverId: string): void {
	const state = loadState();

	delete state.sessions[serverId];
	saveState(state);
}

function findSessionByState(oauthState: string): StoredMcpOAuthSession | undefined {
	return Object.values(loadState().sessions).find((session) => session.state === oauthState);
}

function stripOAuthCallbackParams(url: URL): URL {
	const cleaned = new URL(url.href);

	cleaned.searchParams.delete(OAUTH_CALLBACK_MARKER_PARAM);
	cleaned.searchParams.delete(OAUTH_CODE_PARAM);
	cleaned.searchParams.delete(OAUTH_ERROR_PARAM);
	cleaned.searchParams.delete('error_description');
	cleaned.searchParams.delete(OAUTH_STATE_PARAM);

	return cleaned;
}

/**
 * PKCE (required by the MCP OAuth spec) needs SubtleCrypto to hash the code
 * verifier, and browsers only expose `crypto.subtle` in a "secure context":
 * https:, or http: on localhost/127.0.0.1 specifically - not plain http: on
 * any other hostname, even on a private network (e.g. `http://ryzen:8080`).
 * Without this check that fails deep inside the PKCE library with an opaque
 * "Cannot read properties of undefined (reading 'digest')".
 */
export function assertSecureContextForOAuth(): void {
	if (!globalThis.isSecureContext) {
		throw new Error(
			'MCP OAuth requires a secure context (HTTPS, or http://localhost). ' +
				`This page is served from ${globalThis.location?.origin ?? 'a non-secure origin'}, ` +
				'so the browser has disabled the crypto APIs PKCE needs. Access the web UI over ' +
				'HTTPS, or from localhost/127.0.0.1 on the machine running llama-server, to use OAuth.'
		);
	}
}

/**
 * Wraps `fetch` so OAuth discovery/registration/token requests for a proxied
 * server go through llama-server's `/cors-proxy` instead of hitting the
 * target origin directly from the browser (which would be blocked by CORS
 * for servers that do not explicitly allow this app's origin).
 */
function createProxyingFetch(): typeof fetch {
	return async (input, init) => {
		const requestUrlStr =
			typeof input === 'string' ? input : input instanceof URL ? input.href : '';
		const proxiedUrl = requestUrlStr ? buildProxiedUrl(requestUrlStr) : undefined;
		const target = proxiedUrl ?? input;
		const headers = new Headers(init?.headers);
		const proxiedHeaders = buildProxiedHeaders(Object.fromEntries(headers.entries()));

		return fetch(target, {
			...init,
			headers: {
				...getAuthHeaders(),
				...proxiedHeaders
			}
		});
	};
}

/**
 * Browser-local OAuth provider for remote MCP servers.
 *
 * The MCP SDK owns the protocol details. This provider persists the browser
 * session material needed across the authorization redirect.
 */
export class BrowserMcpOAuthProvider implements OAuthClientProvider {
	readonly serverId: string;
	readonly serverUrl: string;
	readonly useProxy: boolean;
	private readonly _redirectUrl: string;
	private readonly _returnUrl: string;

	get clientMetadata(): OAuthClientMetadata {
		return {
			client_name: MCP_CLIENT_NAME,
			grant_types: ['authorization_code', 'refresh_token'],
			redirect_uris: [this._redirectUrl],
			response_types: ['code'],
			software_id: MCP_CLIENT_NAME,
			software_version: DEFAULT_CLIENT_VERSION,
			token_endpoint_auth_method: 'none'
		};
	}

	get redirectUrl(): string {
		return this._redirectUrl;
	}

	static beginInteractiveAuthorization(targetWindow: Window | null): void {
		interactiveAuthorizationWindow = targetWindow;
	}

	static clearServer(serverId: string): void {
		deleteSession(serverId);
	}

	static clearStatus(): void {
		clearStatus();
	}

	clientInformation(): OAuthClientInformationMixed | undefined {
		return readSession(this.serverId)?.clientInformation;
	}

	codeVerifier(): string {
		const codeVerifier = readSession(this.serverId)?.codeVerifier;

		if (!codeVerifier) {
			throw new Error('Missing OAuth code verifier for MCP server');
		}

		return codeVerifier;
	}

	static async completeCallbackFromLocation(
		url = new URL(globalThis.location.href)
	): Promise<McpOAuthCallbackResult | null> {
		if (!this.hasCallbackParams(url)) {
			return null;
		}

		const state = url.searchParams.get(OAUTH_STATE_PARAM);

		if (!state) {
			throw new Error('Missing OAuth state parameter');
		}

		const inFlight = inFlightCallbacksByState.get(state);

		if (inFlight) {
			return inFlight;
		}

		const promise = this.exchangeCallback(url, state).finally(() => {
			inFlightCallbacksByState.delete(state);
		});

		inFlightCallbacksByState.set(state, promise);

		return promise;
	}

	constructor({ redirectUrl, returnUrl, serverId, serverUrl, useProxy }: McpOAuthProviderOptions) {
		this.serverId = serverId;
		this.serverUrl = serverUrl;
		this.useProxy = useProxy ?? false;
		this._redirectUrl = redirectUrl ?? getDefaultRedirectUrl();
		this._returnUrl = returnUrl ?? getDefaultReturnUrl();

		writeSession(serverId, {
			redirectUrl: this._redirectUrl,
			returnUrl: this._returnUrl,
			serverId,
			serverUrl,
			useProxy: this.useProxy
		});
	}

	static hasCallbackParams(url = new URL(globalThis.location.href)): boolean {
		return (
			url.searchParams.has(OAUTH_STATE_PARAM) &&
			(url.searchParams.has(OAUTH_CODE_PARAM) || url.searchParams.has(OAUTH_ERROR_PARAM))
		);
	}

	invalidateCredentials(scope: 'all' | 'client' | 'tokens' | 'verifier'): void {
		if (scope === 'all') {
			deleteSession(this.serverId);

			return;
		}

		const session = readSession(this.serverId);

		if (!session) {
			return;
		}

		const update: Partial<StoredMcpOAuthSession> = {};

		if (scope === 'client') update.clientInformation = undefined;

		if (scope === 'tokens') update.tokens = undefined;

		if (scope === 'verifier') update.codeVerifier = undefined;

		writeSession(this.serverId, update);
	}

	redirectToAuthorization(authorizationUrl: URL): void {
		writeSession(this.serverId, {
			redirectUrl: this._redirectUrl,
			returnUrl: this._returnUrl,
			serverId: this.serverId,
			serverUrl: this.serverUrl,
			useProxy: this.useProxy
		});

		publishStatus({
			authorizationUrl: authorizationUrl.href,
			phase: 'redirecting',
			serverId: this.serverId,
			serverUrl: this.serverUrl,
			timestamp: Date.now()
		});

		if (interactiveAuthorizationWindow && !interactiveAuthorizationWindow.closed) {
			interactiveAuthorizationWindow.location.href = authorizationUrl.href;
			interactiveAuthorizationWindow = null;
		}
	}

	saveClientInformation(clientInformation: OAuthClientInformationMixed): void {
		writeSession(this.serverId, { clientInformation });
	}

	saveCodeVerifier(codeVerifier: string): void {
		writeSession(this.serverId, { codeVerifier });
	}

	saveTokens(tokens: OAuthTokens): void {
		writeSession(this.serverId, { tokens });
	}

	/**
	 * Kick off (or resume) the OAuth flow for a server outside of an active
	 * MCP connection attempt, e.g. from an explicit "Authorize" button. Opens
	 * a popup up front (synchronously, from the caller's click handler) so
	 * browsers don't block it, then redirects that popup once the SDK has
	 * discovered the authorization endpoint.
	 */
	static async startAuthorization(
		serverId: string,
		serverUrl: string,
		useProxy: boolean,
		popup: Window | null
	): Promise<void> {
		this.beginInteractiveAuthorization(popup);

		try {
			assertSecureContextForOAuth();

			// A previous, still-in-flight attempt (e.g. Authorize clicked again
			// before an earlier popup finished, or before its redirect ever
			// completed) may have left a state/PKCE verifier pair behind. state()
			// reuses whatever is stored for this serverId, but codeVerifier is
			// regenerated fresh on every authInternal() call - so without this,
			// starting a new attempt overwrites the verifier an older, still-live
			// redirect depends on while keeping the same state, and the code that
			// redirect eventually returns fails PKCE verification against the
			// verifier this new attempt just wrote.
			writeSession(serverId, { codeVerifier: undefined, state: undefined });

			const provider = new BrowserMcpOAuthProvider({ serverId, serverUrl, useProxy });

			await auth(provider, {
				fetchFn: useProxy ? createProxyingFetch() : undefined,
				serverUrl
			});
		} catch (error) {
			publishStatus({
				message: error instanceof Error ? error.message : String(error),
				phase: 'error',
				serverId,
				serverUrl,
				timestamp: Date.now()
			});
			popup?.close();

			throw error;
		}
	}

	async state(): Promise<string> {
		const existing = readSession(this.serverId)?.state;

		if (existing) {
			return existing;
		}

		const state = createStateToken();

		writeSession(this.serverId, { state });

		return state;
	}

	static subscribeStatus(listener: (status: McpOAuthStatus) => void): () => void {
		const onCustomEvent = (event: Event) => {
			listener((event as CustomEvent<McpOAuthStatus>).detail);
		};
		const onStorage = (event: StorageEvent) => {
			if (event.key !== MCP_OAUTH_STATUS_LOCALSTORAGE_KEY || !event.newValue) {
				return;
			}

			try {
				listener(JSON.parse(event.newValue) as McpOAuthStatus);
			} catch (error) {
				console.warn('[MCP OAuth] Failed to parse OAuth status event:', error);
			}
		};

		globalThis.addEventListener?.(OAUTH_STATUS_EVENT, onCustomEvent);
		globalThis.addEventListener?.('storage', onStorage);

		return () => {
			globalThis.removeEventListener?.(OAUTH_STATUS_EVENT, onCustomEvent);
			globalThis.removeEventListener?.('storage', onStorage);
		};
	}

	tokens(): OAuthTokens | undefined {
		return readSession(this.serverId)?.tokens;
	}

	async validateResourceURL(_serverUrl: string | URL, resource?: string): Promise<URL | undefined> {
		if (!resource) {
			return undefined;
		}

		if (
			!checkResourceAllowed({
				configuredResource: resource,
				requestedResource: this.serverUrl
			})
		) {
			throw new Error(`Protected resource ${resource} does not match MCP server ${this.serverUrl}`);
		}

		return new URL(resource);
	}

	private static async exchangeCallback(
		url: URL,
		state: string
	): Promise<McpOAuthCallbackResult | null> {
		const session = findSessionByState(state);

		if (!session) {
			if (consumedStates.has(state)) {
				// Already consumed by a concurrent call in another window/tab (the
				// state is cleared as soon as a session claims it, below) - nothing
				// left to do.
				return null;
			}

			throw new Error('No pending MCP OAuth session matches this callback');
		}

		// Claim the session before doing anything async: this is what a
		// concurrent completion in another window/tab sees to know the
		// (single-use) code has already been claimed.
		consumedStates.add(state);
		writeSession(session.serverId, { state: undefined });

		const error = url.searchParams.get(OAUTH_ERROR_PARAM);

		if (error) {
			publishStatus({
				message: error,
				phase: 'error',
				serverId: session.serverId,
				serverUrl: session.serverUrl,
				timestamp: Date.now()
			});

			throw new Error(`MCP OAuth failed: ${error}`);
		}

		const authorizationCode = url.searchParams.get(OAUTH_CODE_PARAM);

		if (!authorizationCode) {
			throw new Error('Missing OAuth authorization code');
		}

		const provider = new BrowserMcpOAuthProvider({
			redirectUrl: session.redirectUrl,
			returnUrl: session.returnUrl,
			serverId: session.serverId,
			serverUrl: session.serverUrl,
			useProxy: session.useProxy
		});

		// The token exchange bypasses the transport-layer fetch shim entirely
		// (this runs on the standalone redirect-back page load, before any
		// transport exists), so a proxied server needs its own fetchFn here -
		// otherwise the token-endpoint POST goes directly to the target origin
		// and gets blocked by CORS just like unproxied discovery would.
		await auth(provider, {
			authorizationCode,
			fetchFn: session.useProxy ? createProxyingFetch() : undefined,
			serverUrl: session.serverUrl
		});
		writeSession(session.serverId, { codeVerifier: undefined, state: undefined });
		publishStatus({
			phase: 'complete',
			serverId: session.serverId,
			serverUrl: session.serverUrl,
			timestamp: Date.now()
		});

		const returnUrl = stripOAuthCallbackParams(new URL(session.returnUrl));

		globalThis.history?.replaceState(null, '', returnUrl.href);

		if (globalThis.opener) {
			setTimeout(() => globalThis.close?.(), 500);
		}

		return {
			returnUrl: returnUrl.href,
			serverId: session.serverId,
			serverUrl: session.serverUrl
		};
	}
}
