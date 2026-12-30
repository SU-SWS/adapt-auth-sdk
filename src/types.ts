/**
 * User data structure for session storage
 */
export type User = {
  /**
   * Unique and stable identifier for the user.
   * This value is used as the primary identifier for authentication.
   * It must be unique across all users and should not change over time.
   */
  id: string;

  /**
   * Email address of the user (optional)
   */
  email?: string;

  /**
   * Full name of the user (optional)
   */
  name?: string;

  /**
   * Profile image URL of the user (optional)
   */
  imageUrl?: string;
  [key: string]: unknown; // Allow additional user properties
};

/**
 * Session data structure
 */
export type Session = {
  /**
   * Unique identifier for this session (UUID).
   *
   * - Generated when the session is created (random UUID v4)
   * - Stays the same for the life of the session, including across
   *   `updateSession()` and `refreshSession()`
   * - A new ID is issued on every login
   *
   * Not to be confused with `user.sessionId`, the IdP's own session ID.
   */
  id: string;
  user: User;
  meta?: Record<string, unknown>; // developer-defined metadata
  issuedAt: number;
  expiresAt: number;
};

/**
 * Session data accepted by `SessionManager.sealSession()`.
 * Same as `Session`, but `id` is optional and generated when omitted or empty.
 */
export type SessionInput = Omit<Session, 'id'> & { id?: string };

/**
 * RelayState payload structure
 *
 * - entity: The SAML entity identifier
 * - returnTo: The callback URL where IdP posts SAML response
 * - finalDestination: Where user redirects after authentication
 */
export interface RelayStatePayload {
  entity?: string;
  returnTo?: string;
  finalDestination?: string;
}

/**
 * Structured logger interface
 */
export interface Logger {
  debug(message: string, meta?: Record<string, unknown>): void;
  info(message: string, meta?: Record<string, unknown>): void;
  warn(message: string, meta?: Record<string, unknown>): void;
  error(message: string, meta?: Record<string, unknown>): void;
}

/**
 * Required SAML configuration (minimal fields developers must provide)
 */
export interface RequiredSamlConfig {
  /**
   * SAML entity/issuer identifier (required)
   */
  issuer: string;

  /**
   * IdP certificate for validating SAML responses (required)
   */
  idpCert: string;

  /**
   * Base URL of your application where SAML responses are received (required)
   */
  callbackOrigin: string;
}

/**
 * Optional SAML configuration with sensible defaults
 */
export interface OptionalSamlConfig {
  /**
   * URL to initiate SAML login via service provider
   * @default `https://${issuer}.stanford.edu/api/sso/login`
   */
  serviceProviderLoginUrl?: string;

  /**
   * Path component for ACS (Assertion Consumer Service) URL
   * @default ''
   */
  callbackPath?: string;

  /**
   * Private key for SAML signing (if different from idpCert)
   * @default process.env.ADAPT_AUTH_SAML_PRIVATE_KEY || idpCert
   */
  privateKey?: string;

  /**
   * Private key for SAML decryption
   * @default process.env.ADAPT_AUTH_SAML_DECRYPTION_KEY
   */
  decryptionPvk?: string;

  /**
   * SAML audience (usually entity URL)
   * @default `https://${issuer}.stanford.edu`
   */
  audience?: string;

  /**
   * Require signed SAML assertions
   * @default true
   */
  wantAssertionsSigned?: boolean;

  /**
   * Require signed SAML responses
   * @default true
   */
  wantAuthnResponseSigned?: boolean;

  /**
   * Allowed clock skew in milliseconds for time-based validations
   * @default 60000 (1 minute)
   */
  acceptedClockSkewMs?: number;

  /**
   * Entity ID of the IdP. Responses from any other issuer are rejected.
   * Set to `false` to skip the check without a deprecation warning.
   * @default undefined (not checked, and node-saml shows a deprecation warning)
   */
  idpIssuer?: string | false;

  /**
   * Reject a SAML assertion that has already been received.
   * Received IDs are kept in memory per SAMLProvider instance, so a replay sent
   * to another server or serverless instance is not detected.
   * @default undefined (not checked, and node-saml shows a deprecation warning)
   */
  rejectReplayedAssertions?: boolean;

  /**
   * SAML signature algorithm
   * @default 'sha256'
   */
  signatureAlgorithm?: string;

  /**
   * SAML identifier format
   * @default 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified'
   */
  identifierFormat?: string;

  /**
   * Allow creation of new accounts
   * @default false
   */
  allowCreate?: boolean;

  /**
   * Additional parameters for SAML requests
   * @default {}
   */
  additionalParams?: Record<string, unknown>;

  /**
   * Additional authorization parameters
   * @default {}
   */
  additionalAuthorizeParams?: Record<string, unknown>;
}

/**
 * Complete SAML configuration (combines required and optional)
 */
export type SamlConfig = RequiredSamlConfig & OptionalSamlConfig;

/**
 * Required session configuration (minimal fields developers must provide)
 */
export interface RequiredSessionConfig {
  /**
   * Session cookie name (required)
   */
  name: string;

  /**
   * Secret for encrypting session data - must be 32+ characters (required)
   */
  secret: string;
}

/**
 * Optional session configuration with sensible defaults
 */
export interface OptionalSessionConfig {
  /**
   * Cookie configuration options
   */
  cookie?: {
    /**
     * Prevent client-side JavaScript access to cookie
     * @default true
     */
    httpOnly?: boolean;

    /**
     * Only send cookie over HTTPS in production
     * @default true
     */
    secure?: boolean;

    /**
     * SameSite cookie attribute for CSRF protection
     * @default 'lax'
     */
    sameSite?: 'lax' | 'strict' | 'none';

    /**
     * Cookie path
     * @default '/'
     */
    path?: string;

    /**
     * Cookie domain (optional)
     */
    domain?: string;

    /**
     * Cookie max age in seconds (optional).
     *
     * When omitted, the encrypted session cookie lasts 14 days (iron-session's
     * default) and the JS-readable `-session` cookie ends when the browser closes.
     * When set, both cookies use this value. Sealed session data expires after
     * 14 days regardless, so values above 1209600 do not extend a session.
     */
    maxAge?: number;
  };

  /**
   * Cookie size warning threshold in bytes
   * @default 3500
   */
  cookieSizeThreshold?: number;
}

/**
 * Complete session configuration (combines required and optional)
 */
export type SessionConfig = RequiredSessionConfig & OptionalSessionConfig;

// Types mirroring the cookie-store shape accepted by `iron-session`'s
// getIronSession(cookies, options) overload. We keep a minimal local
// representation here so other modules can safely cast their adapters.
// See: node_modules/iron-session/dist/index.d.ts for the authoritative
// declaration (CookieStore / ResponseCookie types).
export type IronCookieSet = {
  (name: string, value: string, cookie?: Partial<Record<string, unknown>>): void;
  (options: { name: string; value: string; httpOnly?: boolean; maxAge?: number; domain?: string; path?: string; sameSite?: 'lax' | 'strict' | 'none'; secure?: boolean; expires?: Date; priority?: string }): void;
};

export interface IronCookieStore {
  get: (name: string) => { name: string; value: string } | undefined;
  set: IronCookieSet;
}

/**
 * Required authentication configuration (minimal fields developers must provide)
 */
export interface RequiredAuthConfig {
  /**
   * SAML configuration - only required fields need to be provided
   */
  saml: RequiredSamlConfig;

  /**
   * Session configuration - only required fields need to be provided
   */
  session: RequiredSessionConfig;
}

/**
 * Optional authentication configuration with sensible defaults
 */
export interface OptionalAuthConfig {
  /**
   * Optional SAML configuration (will use sensible defaults)
   */
  saml?: OptionalSamlConfig;

  /**
   * Optional session configuration (will use sensible defaults)
   */
  session?: OptionalSessionConfig;

  /**
   * Custom logger implementation
   * @default DefaultLogger
   */
  logger?: Logger;

  /**
   * Enable verbose logging for debugging
   * @default false
   */
  verbose?: boolean;

  /**
   * Authentication event callbacks
   */
  callbacks?: AuthCallbacks;
}

/**
 * Complete authentication configuration (combines required and optional)
 *
 * @example
 * ```typescript
 * // Minimal configuration (only required fields)
 * const config = {
 *   saml: {
 *     issuer: 'your-entity-id',
 *     idpCert: 'your-certificate',
 *     returnToOrigin: 'https://your-app.com'
 *   },
 *   session: {
 *     name: 'my-session',
 *     secret: 'your-32-character-secret-key!!'
 *   }
 * };
 *
 * // With optional configurations
 * const configWithOptions = {
 *   saml: {
 *     issuer: 'your-entity-id',
 *     idpCert: 'your-certificate',
 *     returnToOrigin: 'https://your-app.com',
 *     // Optional: customize service provider URL
 *     serviceProviderLoginUrl: 'https://custom-sso.stanford.edu/login'
 *   },
 *   session: {
 *     name: 'my-session',
 *     secret: 'your-32-character-secret-key!!',
 *     // Optional: customize cookie settings
 *     cookie: {
 *       secure: true,
 *       sameSite: 'strict'
 *     }
 *   },
 *   // Optional: enable debug logging
 *   verbose: true,
 *   // Optional: customize user mapping
 *   callbacks: {
 *     mapProfile: (profile) => ({
 *       id: profile.encodedSUID,
 *       email: `${profile.userName}@stanford.edu`
 *     })
 *   }
 * };
 * ```
 */
export type AuthConfig = RequiredAuthConfig & OptionalAuthConfig;

/**
 * Callbacks for customizing authentication behavior
 */
export type AuthCallbacks = {
  /**
   * Called after successful SAML authentication to map SAML profile to User
   */
  mapProfile?: (profile: SAMLProfile) => Promise<User> | User;

  /**
   * Called when creating/updating session to enrich session data
   */
  session?: (params: {
    session: Session;
    user: User;
    req: Request;
  }) => Promise<Session> | Session;

  /**
   * Called on authentication events
   */
  signIn?: (params: { user: User; profile: SAMLProfile }) => Promise<void> | void;
  signOut?: (params: { session: Session }) => Promise<void> | void;
};

/**
 * Login options
 */
export type LoginOptions = {
  finalDestination?: string;
  [key: string]: unknown;
};

/**
 * Authentication options for ACS
 */
export type AuthenticateOptions = {
  req: Request;
  callbacks?: AuthCallbacks;
};

/**
 * Logout options
 */
export type LogoutOptions = {
  slo?: boolean; // Single Logout
  redirectTo?: string;
};

/**
 * SAML Response structure from Stanford
 */
export type SAMLResponseAttributes = {
  firstName?: string;
  lastName?: string;
  'oracle:cloud:identity:sessionid': string;
  encodedSUID: string;
  suid?: string;
  'oracle:cloud:identity:url': string;
  userName: string;
  [key: string]: unknown;
};

/**
 * Extended SAML Profile with Stanford-specific attributes
 */
export type SAMLProfile = {
  inResponseTo?: string;
  issuer?: string;
  nameID?: string;
  nameIDFormat?: string;
  sessionIndex?: string;
  attributes?: SAMLResponseAttributes;
  [key: string]: unknown;
} & SAMLResponseAttributes;

/**
 * SAML Response result
 */
export type SAMLResponse = {
  profile?: SAMLProfile;
  loggedOut?: boolean;
};

/**
 * Error types
 */
export class AuthError extends Error {
  public code: string;
  public statusCode: number;

  constructor(message: string, code: string, statusCode = 500) {
    super(message);
    this.name = 'AuthError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

/**
 * Context passed to route handlers
 */
export type AuthContext = {
  session?: Session;
  user?: User;
  isAuthenticated: boolean;
};

/**
 * Route handler type
 */
export type RouteHandler = (
  req: Request,
  context: AuthContext
) => Promise<Response> | Response;

/**
 * Required configuration for AdaptNext (minimal fields developers must provide)
 */
export interface RequiredAdaptNextConfig {
  /**
   * SAML configuration - only required fields need to be provided
   */
  saml: RequiredSamlConfig;

  /**
   * Session configuration - only required fields need to be provided
   */
  session: RequiredSessionConfig;
}

/**
 * Optional configuration for AdaptNext with sensible defaults
 */
export interface OptionalAdaptNextConfig {
  /**
   * Optional SAML configuration (will use sensible defaults)
   */
  saml?: OptionalSamlConfig;

  /**
   * Optional session configuration (will use sensible defaults)
   */
  session?: OptionalSessionConfig;

  /**
   * Custom logger implementation
   * @default DefaultLogger
   */
  logger?: Logger;

  /**
   * Enable verbose logging for debugging
   * @default false
   */
  verbose?: boolean;

  /**
   * Authentication event callbacks
   */
  callbacks?: AuthCallbacks;
}

/**
 * Complete configuration for AdaptNext (combines required and optional)
 */
export type AdaptNextConfig = RequiredAdaptNextConfig & OptionalAdaptNextConfig;