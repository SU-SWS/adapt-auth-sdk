/**
 * SAML 2.0 authentication provider for Stanford Pass
 *
 * This module provides SAML Service Provider (SP) functionality for integrating
 * with Stanford Pass' Identity Provider. It handles:
 *
 * - SP-initiated SAML authentication flows
 * - AuthnRequest generation with RelayState
 * - SAML Response validation and signature verification
 * - User profile mapping from SAML attributes
 * - Secure final destination path handling
 *
 * The implementation uses @node-saml/node-saml for SAML protocol handling
 * and provides Stanford-specific defaults and attribute mapping.
 *
 * @module saml
 */

import { SAML, SamlConfig as NodeSamlConfig, ValidateInResponseTo } from '@node-saml/node-saml';
import {
  SamlConfig,
  SAMLProfile,
  SAMLResponse,
  LoginOptions,
  AuthenticateOptions,
  User,
  Logger,
  RelayStatePayload,
  AuthError,
} from './types.js';
import { AuthUtils } from './utils.js';
import { DefaultLogger } from './logger.js';

/**
 * SAML authentication provider for Stanford Pass
 *
 * Handles the complete SAML Service Provider flow:
 * 1. Generate AuthnRequest and redirect to Stanford Pass
 * 2. Receive and validate SAML Response from IdP
 * 3. Map SAML attributes to user profile
 * 4. Handle RelayState for final destination path
 *
 * Features:
 * - SP-initiated authentication only (IdP-initiated not supported)
 * - RelayState-based final destination handling
 * - Configurable certificate validation
 * - Stanford-specific attribute mapping
 * - Comprehensive error handling and logging
 *
 * @example
 * ```typescript
 * const samlProvider = new SAMLProvider({
 *   issuer: 'my-app-entity-id',
 *   idpCert: process.env.ADAPT_AUTH_SAML_CERT,
 *   callbackOrigin: 'https://myapp.com'
 * });
 *
 * // Redirect to login
 * const response = await samlProvider.login({ finalDestination: '/dashboard' });
 *
 * // Handle callback
 * const { user } = await samlProvider.authenticate({ req: request });
 * ```
 */
export class SAMLProvider {
  private provider: SAML;
  private config: Required<SamlConfig>;
  private logger: Logger;

  /**
   * Create a new SAML authentication provider
   *
   * Initializes the SAML provider with configuration validation and sensible defaults.
   * Environment variables are used as fallbacks for configuration options.
   *
   * @param config - SAML configuration (required and optional settings)
   * @param logger - Optional logger instance (defaults to DefaultLogger)
   *
   * @throws {AuthError} If required configuration is missing or invalid
   *
   * @example
   * ```typescript
   * // Minimal configuration
   * const provider = new SAMLProvider({
   *   issuer: 'my-app',
   *   idpCert: certString,
   *   callbackOrigin: 'https://myapp.com'
   * });
   *
   * // With custom options
   * const provider = new SAMLProvider({
   *   issuer: 'my-app',
   *   idpCert: certString,
   *   callbackOrigin: 'https://myapp.com',
   *   wantAssertionsSigned: true,
   *   acceptedClockSkewMs: 30000
   * }, customLogger);
   * ```
   */
  constructor(config: SamlConfig, logger?: Logger) {
    this.logger = logger || new DefaultLogger();

    // Build configuration with defaults and environment variable fallbacks
    const samlConfig = {
      // Required fields (must be provided)
      issuer: config.issuer || process.env.ADAPT_AUTH_SAML_ENTITY,
      idpCert: config.idpCert || process.env.ADAPT_AUTH_SAML_CERT,
      callbackOrigin: config.callbackOrigin || process.env.ADAPT_AUTH_SAML_CALLBACK_ORIGIN,

      // Optional fields with sensible defaults
      audience: config.audience || `https://${config.issuer || process.env.ADAPT_AUTH_SAML_ENTITY || 'adapt-sso-uat'}.stanford.edu`,
      privateKey: config.privateKey || process.env.ADAPT_AUTH_SAML_PRIVATE_KEY || config.idpCert || process.env.ADAPT_AUTH_SAML_CERT || '',
      decryptionPvk: config.decryptionPvk || process.env.ADAPT_AUTH_SAML_DECRYPTION_KEY || '',

      // Service provider configuration with defaults
      serviceProviderLoginUrl: config.serviceProviderLoginUrl || process.env.ADAPT_AUTH_SAML_SP_URL || `https://${config.issuer || process.env.ADAPT_AUTH_SAML_ENTITY}.stanford.edu/api/sso/login`,
      callbackPath: config.callbackPath || process.env.ADAPT_AUTH_SAML_CALLBACK_PATH || '',

      // SAML protocol settings with secure defaults
      signatureAlgorithm: config.signatureAlgorithm || 'sha256',
      identifierFormat: config.identifierFormat || 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
      allowCreate: config.allowCreate ?? false,
      wantAssertionsSigned: config.wantAssertionsSigned ?? true,
      wantAuthnResponseSigned: config.wantAuthnResponseSigned ?? true,
      acceptedClockSkewMs: config.acceptedClockSkewMs ?? 60000,

      // No defaults: when unset, node-saml skips the check and warns that a choice is needed
      idpIssuer: config.idpIssuer,
      rejectReplayedAssertions: config.rejectReplayedAssertions,

      // Additional parameters with defaults
      additionalParams: config.additionalParams || {},
      additionalAuthorizeParams: config.additionalAuthorizeParams || {},

      // Hardcoded callback URL (managed by SP middleware)
      callbackUrl: 'https://adapt-sso-uat.stanford.edu/api/sso/auth',
    };

    // Store the merged configuration
    this.config = samlConfig as Required<SamlConfig>;

    // Validate required configuration
    this.validateConfig();

    // Create SAML provider with compatible config
    const nodesamlConfig = {
      issuer: samlConfig.issuer,
      idpCert: samlConfig.idpCert,
      audience: samlConfig.audience,
      privateKey: samlConfig.privateKey,
      decryptionPvk: samlConfig.decryptionPvk,
      identifierFormat: samlConfig.identifierFormat,
      wantAssertionsSigned: samlConfig.wantAssertionsSigned,
      wantAuthnResponseSigned: samlConfig.wantAuthnResponseSigned,
      acceptedClockSkewMs: samlConfig.acceptedClockSkewMs,
      idpIssuer: samlConfig.idpIssuer,
      rejectReplayedAssertions: samlConfig.rejectReplayedAssertions,
      signatureAlgorithm: samlConfig.signatureAlgorithm,
      digestAlgorithm: 'sha256',
      // The Stanford service provider issues the AuthnRequest, so there is no request ID to match here
      validateInResponseTo: ValidateInResponseTo.never,
      allowCreate: samlConfig.allowCreate,
      callbackUrl: samlConfig.callbackUrl,
      // Convert additionalParams to strings for node-saml compatibility
      additionalParams: Object.fromEntries(
        Object.entries(samlConfig.additionalParams).map(([k, v]) => [k, String(v)])
      ),
      additionalAuthorizeParams: Object.fromEntries(
        Object.entries(samlConfig.additionalAuthorizeParams).map(([k, v]) => [k, String(v)])
      ),
    };

    this.provider = new SAML(nodesamlConfig as NodeSamlConfig);

    this.logger.debug('SAML provider initialized', {
      issuer: this.config.issuer,
      audience: this.config.audience,
      serviceProviderLoginUrl: this.config.serviceProviderLoginUrl,
      callbackOrigin: this.config.callbackOrigin,
    });
  }

  /**
   * Validate required SAML configuration
   *
   * Ensures that all required configuration fields are present and non-empty.
   * Throws descriptive errors to help with configuration debugging.
   *
   * @throws {AuthError} If required configuration is missing
   * @private
   */
  private validateConfig(): void {
    const required = ['issuer', 'idpCert'];
    const missing = required.filter(key => {
      const value = this.config[key as keyof SamlConfig];
      return !value || (typeof value === 'string' && value.trim() === '');
    });

    if (missing.length > 0) {
      throw new AuthError(
        `Missing required SAML configuration: ${missing.join(', ')}`,
        'INVALID_CONFIG',
        400
      );
    }
  }

  /**
   * Generate login URL for SAML authentication
   *
   * Creates a Stanford Pass login URL with proper parameters:
   * - entity: The SAML entity/issuer identifier
   * - return_to: ACS callback URL where SAML response will be posted
   * - final_destination: Where user should go after authentication
   * - RelayState: Payload containing final destination path (if provided)
   *
   * @param options - Login options including finalDestination path and additional parameters
   * @returns Promise resolving to the complete login URL
   *
   * @example
   * ```typescript
   * // Basic login URL
   * const url = await samlProvider.getLoginUrl();
   *
   * // With final destination
   * const url = await samlProvider.getLoginUrl({
   *   finalDestination: '/dashboard'
   * });
   *
   * // With additional parameters
   * const url = await samlProvider.getLoginUrl({
   *   finalDestination: '/admin',
   *   forceAuthn: 'true'
   * });
   * ```
   *
   * @throws {Error} If URL generation fails
   */
  async getLoginUrl(options: LoginOptions = {}): Promise<string> {
    try {
      const { finalDestination, ...additionalParams } = options;
      // Default to root path if no finalDestination provided
      // Note: callbackPath is for the ACS endpoint, not a user destination
      const destinationPath = finalDestination || '/';

      // Build RelayState payload
      const callbackUrl = new URL(this.config.callbackPath, this.config.callbackOrigin).toString();
      const payload: RelayStatePayload = {
        entity: this.config.issuer,
        returnTo: callbackUrl,
      };
      if (finalDestination) {
        payload.finalDestination = finalDestination as string;
      }
      const relayState = JSON.stringify(payload);

      // Build service provider login URL
      const params = new URLSearchParams({
        entity: this.config.issuer,
        return_to: callbackUrl,
        final_destination: destinationPath as string,
        RelayState: relayState,
        ...additionalParams,
      });

      const loginUrl = `${this.config.serviceProviderLoginUrl}?${params.toString()}`;

      this.logger.debug('Generated login URL', {
        hasRelayState: !!relayState,
        callback: callbackUrl,
        final_destination: destinationPath,
        loginUrl: loginUrl.split('?')[0], // Log URL without parameters for security
      });

      return loginUrl;
    } catch (error) {
      this.logger.error('Failed to generate login URL', {
        error: error instanceof Error ? error.message : 'Unknown error',
        options
      });
      throw error;
    }
  }

  /**
   * Initiate SAML login by redirecting to IdP
   *
   * Generates a login URL and returns a 302 redirect Response.
   * This is a convenience method that combines getLoginUrl() with Response.redirect().
   *
   * @param options - Login options including finalDestination path
   * @returns Promise resolving to a redirect Response to the IdP login page
   *
   * @example
   * ```typescript
   * // In a route handler
   * export async function GET() {
   *   return samlProvider.login({ finalDestination: '/dashboard' });
   * }
   * ```
   */
  async login(options: LoginOptions = {}): Promise<Response> {
    const loginUrl = await this.getLoginUrl(options);
    this.logger.debug('Generated login URL:', { loginUrl });
    return Response.redirect(loginUrl, 302);
  }

  /**
   * Authenticate SAML response from IdP
   *
   * Validates and processes the SAML response received at the ACS endpoint:
   * 1. Extracts SAMLResponse from POST body
   * 2. Validates SAML signatures and assertions
   * 3. Processes RelayState for final destination path
   * 4. Maps SAML attributes to User object
   * 5. Calls authentication callbacks
   *
   * @param options - Authentication options with request and callbacks
   * @returns Promise resolving to authenticated user, profile, and finalDestination path
   *
   * @throws {AuthError} If authentication fails or SAML response is invalid
   *
   * @example
   * ```typescript
   * // In ACS route handler
   * export async function POST(request: Request) {
   *   const { user, profile, finalDestination } = await samlProvider.authenticate({
   *     req: request,
   *     callbacks: {
   *       mapProfile: (profile) => ({
   *         id: profile.encodedSUID,
   *         email: `${profile.userName}@stanford.edu`,
   *         name: `${profile.firstName} ${profile.lastName}`
   *       })
   *     }
   *   });
   *
   *   // Create session and redirect
   *   await sessionManager.createSession(user);
   *   return Response.redirect(finalDestination || '/dashboard');
   * }
   * ```
   */
  async authenticate(options: AuthenticateOptions): Promise<{
    user: User;
    profile: SAMLProfile;
    finalDestination?: string;
  }> {
    const { req, callbacks } = options;

    try {
      // Validate request
      if (!req || !(req instanceof Request)) {
        throw new AuthError('Invalid request object provided', 'INVALID_REQUEST', 400);
      }

      // Extract SAML response from request body
      const requestText = await req.text();
      if (!requestText) {
        throw new AuthError('No request body found', 'MISSING_BODY', 400);
      }

      // Parse form data
      const formData = new URLSearchParams(requestText);
      const samlResponse = formData.get('SAMLResponse');
      const relayState = formData.get('RelayState');

      if (!samlResponse) {
        throw new AuthError('No SAMLResponse found in request', 'MISSING_SAML_RESPONSE', 400);
      }

      this.logger.debug('Received SAML response', {
        hasRelayState: !!relayState,
        samlResponseLength: samlResponse.length,
      });

      // Validate SAML response
      const result = await this.provider.validatePostResponseAsync({
        SAMLResponse: samlResponse
      }) as SAMLResponse;

      if (!result || !result.profile) {
        throw new AuthError('Invalid SAML response or missing profile', 'INVALID_SAML_RESPONSE', 400);
      }

      const profile = result.profile as SAMLProfile;

      this.logger.info('SAML authentication successful', {
        nameID: profile.nameID,
        issuer: profile.issuer,
        sessionIndex: profile.sessionIndex,
      });

      // Process RelayState to get final destination path
      let finalDestination: string | undefined;
      if (relayState) {
        finalDestination = await this.processRelayState(relayState);
      }

      // Map SAML profile to User object
      let user: User;
      if (callbacks?.mapProfile) {
        user = await callbacks.mapProfile(profile);
      } else {
        user = this.defaultMapProfile(profile);
      }

      // Call signIn callback if provided
      if (callbacks?.signIn) {
        await callbacks.signIn({ user, profile });
      }

      this.logger.info('User authentication completed', {
        userId: user.id,
        finalDestination,
      });

      return { user, profile, finalDestination };

    } catch (error) {
      this.logger.error('SAML authentication failed', {
        error: error instanceof Error ? error.message : 'Unknown error',
        stack: error instanceof Error ? error.stack : undefined,
      });

      if (error instanceof AuthError) {
        throw error;
      }

      throw new AuthError(
        'SAML authentication failed',
        'AUTHENTICATION_FAILED',
        500
      );
    }
  }

  /**
   * Process RelayState to extract final destination path
   *
   * Parses and validates the RelayState parameter from SAML response:
   * 1. Decodes JSON payload from RelayState
   * 2. Extracts final_destination path
   * 3. Sanitizes path to prevent open redirects
   * 4. Returns safe path or fallback
   *
   * @param relayState - RelayState parameter from SAML response
   * @returns Promise resolving to sanitized final destination path or undefined
   *
   * @private
   * @security Paths are sanitized to prevent open redirect attacks
   */
  private async processRelayState(relayState: string): Promise<string | undefined> {
    // Parse RelayState as simple JSON
    let payload: RelayStatePayload;

    try {
      // Parse RelayState as simple JSON
      payload = JSON.parse(relayState);
    } catch (error) {
      this.logger.warn('Malformed RelayState: invalid JSON', {
        error: error instanceof Error ? error.message : String(error),
        relayState,
      });
      return undefined;
    }

    // Sanitize finalDestination path (where user goes after auth)
    try {
      if (payload.finalDestination) {
        const sanitized = AuthUtils.sanitizeReturnTo(payload.finalDestination);
        if (!sanitized) {
          this.logger.warn('Final destination path failed sanitization', { finalDestination: payload.finalDestination });
          return '/';
        }
        return sanitized;
      }
      return undefined;
    } catch (error) {
      this.logger.error('Failed to process RelayState', {
        error: error instanceof Error ? error.message : 'Unknown error',
      });
      return undefined;
    }
  }

  /**
   * Default mapping from SAML profile to User
   *
   * Maps Stanford Pass SAML attributes to a standardized User object:
   * - encodedSUID -> user.id (primary identifier)
   * - userName -> email domain (@stanford.edu)
   * - firstName + lastName -> display name
   * - Preserves additional Stanford-specific attributes
   *
   * @param profile - SAML profile with Stanford attributes
   * @returns User object with mapped attributes
   *
   * @example
   * ```typescript
   * // Stanford SAML attributes typically include:
   * // - encodedSUID: Unique Stanford ID
   * // - userName: SUNet ID
   * // - firstName: Given name
   * // - lastName: Family name
   * // - suid: Numeric Stanford ID
   * ```
   *
   * @private
   */
  private defaultMapProfile(profile: SAMLProfile): User {
    // Extract user information from Stanford SAML attributes
    const attributes = profile.attributes || profile;

    return {
      id: attributes.encodedSUID || profile.nameID || '',
      email: `${attributes.userName || profile.nameID}@stanford.edu`,
      name: [attributes.firstName, attributes.lastName].filter(Boolean).join(' ') || attributes.userName || profile.nameID || '',
      // Include additional Stanford-specific attributes
      suid: attributes.suid,
      encodedSUID: attributes.encodedSUID,
      userName: attributes.userName,
      firstName: attributes.firstName,
      lastName: attributes.lastName,
      sessionId: attributes['oracle:cloud:identity:sessionid'],
    };
  }

  /**
   * Get SAML provider configuration (for debugging)
   *
   * Returns configuration object with sensitive data removed.
   * Useful for debugging configuration issues without exposing secrets.
   *
   * @returns Configuration object with sensitive fields replaced by boolean flags
   *
   * @example
   * ```typescript
   * const config = samlProvider.getConfig();
   * console.log(config);
   * // {
   * //   issuer: 'my-app',
   * //   audience: 'https://my-app.stanford.edu',
   * //   hasPrivateKey: true,
   * //   hasCert: true,
   * //   ...
   * // }
   * ```
   */
  getConfig(): Record<string, unknown> {
    // Return config without sensitive data
    const { privateKey, decryptionPvk, idpCert, ...safeConfig } = this.config;
    return {
      ...safeConfig,
      hasPrivateKey: !!privateKey,
      hasDecryptionKey: !!decryptionPvk,
      hasCert: !!idpCert,
    };
  }
}

/**
 * Create and configure a default SAML provider instance
 *
 * Factory function that creates a SAMLProvider with environment variable fallbacks
 * and sensible defaults for Stanford Pass integration.
 *
 * @param config - Optional SAML configuration (uses environment variables as fallbacks)
 * @param logger - Optional logger instance
 * @returns Configured SAMLProvider instance
 *
 * @example
 * ```typescript
 * // Uses environment variables for configuration
 * const provider = createSAMLProvider();
 *
 * // With partial override
 * const provider = createSAMLProvider({
 *   returnToOrigin: 'https://myapp.com'
 * });
 * ```
 *
 * @throws {AuthError} If required environment variables are missing
 */
export function createSAMLProvider(config?: Partial<SamlConfig>, logger?: Logger): SAMLProvider {
  const defaultConfig = {
    issuer: process.env.ADAPT_AUTH_SAML_ENTITY || 'adapt-sso-uat',
    idpCert: process.env.ADAPT_AUTH_SAML_CERT || '',
    additionalParams: {},
    additionalAuthorizeParams: {},
    ...config,
  };

  return new SAMLProvider(defaultConfig as SamlConfig, logger);
}

// Export the SAML provider class as the main export
export { SAMLProvider as default };
