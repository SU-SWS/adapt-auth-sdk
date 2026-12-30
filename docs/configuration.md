# Configuration

This document covers all configuration options for the ADAPT Auth SDK.

## Environment Variables

The SDK can be configured using environment variables for convenience:

### Required Variables

```bash
# SAML Configuration
ADAPT_AUTH_SAML_ENTITY="your-saml-entity-id"
ADAPT_AUTH_SAML_CERT="-----BEGIN CERTIFICATE-----..."
ADAPT_AUTH_SAML_CALLBACK_ORIGIN="https://your-app.com"

# Session Configuration
ADAPT_AUTH_SESSION_SECRET="your-32-character-minimum-secret"
```

### Optional Variables

See [environment-variables.md](./environment-variables.md) for more information on optional variables.

## Configuration Object

For more control, you can configure the SDK programmatically:

```typescript
import { createAdaptNext } from 'adapt-auth-sdk';

const auth = createAdaptNext({
  saml: {
    // Required
    issuer: 'your-saml-entity',
    idpCert: 'your-idp-certificate',
    callbackOrigin: 'https://your-app.com',

    // Optional
    serviceProviderLoginUrl: 'https://adapt-sso-uat.stanford.edu/api/sso/login',
    callbackPath: '/api/auth/acs',
    relayStateMaxAge: 300, // 5 minutes

    // SAML Protocol Options
    wantAssertionsSigned: true,
    wantAuthnResponseSigned: true,
    acceptedClockSkewMs: 60000,
  },
  session: {
    name: 'adapt-auth-session',
    secret: 'your-session-secret-32-chars-min',
    cookie: {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/',
    },
    cookieSizeThreshold: 3500, // Warn if cookie exceeds this size
  },
  callbacks: {
    // Custom profile mapping
    mapProfile: async (profile) => ({
      id: profile.encodedSUID,
      email: `${profile.userName}@stanford.edu`,
      name: `${profile.firstName} ${profile.lastName}`,
      suid: profile.suid,
    }),

    // Authentication events
    signIn: async ({ user, profile }) => {
      console.log(`User ${user.id} signed in`);
    },
    signOut: async ({ session }) => {
      console.log(`User ${session.user.id} signed out`);
    },
  },
  verbose: process.env.NODE_ENV === 'development',
});
```

## SAML Configuration Options

### Required Options

| Option | Type | Description |
|--------|------|-------------|
| `issuer` | `string` | Your SAML entity ID - Usually a URL |
| `idpCert` | `string` | The IdP certificate for validating SAML responses |
| `callbackOrigin` | `string` | The base URL of your application (where IdP posts back) |

### Optional Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `serviceProviderLoginUrl` | `string` | Stanford SP URL | URL to initiate SAML login |
| `callbackPath` | `string` | `''` | Path component for ACS URL (IdP callback path) |
| `relayStateMaxAge` | `number` | `300` | Max age for RelayState in seconds |
| `wantAssertionsSigned` | `boolean` | `true` | Require signed SAML assertions |
| `wantAuthnResponseSigned` | `boolean` | `true` | Require signed SAML responses |
| `acceptedClockSkewMs` | `number` | `60000` | Allowed clock skew in milliseconds |
| `idpIssuer` | `string \| false` | `undefined` | Entity ID of the IdP. See [Issuer and Replay Checks](#issuer-and-replay-checks) |
| `rejectReplayedAssertions` | `boolean` | `undefined` | Reject an assertion that was already received. See [Issuer and Replay Checks](#issuer-and-replay-checks) |

### Issuer and Replay Checks

Both checks are off unless you set them. Until you do, `node-saml` prints a deprecation warning for each one when the app starts, because its next major version requires `idpIssuer` and rejects replayed assertions.

- **`idpIssuer`**: set it to the `entityID` in your IdP's metadata. Responses from any other issuer are then rejected. A wrong value blocks every login, so test it first. Use `false` to skip the check and silence the warning.
- **`rejectReplayedAssertions`**: set it to `true` to reject a second use of the same assertion. Set it to `false` to keep accepting them and silence the warning.
  - Received IDs are kept in memory for each `SAMLProvider` instance. On serverless or multi-server hosting, a replay that reaches a different instance is not detected.
  - Resubmitting the login response, for example by refreshing the callback page, fails instead of signing the user in again.

```typescript
saml: {
  // ...required options
  idpIssuer: 'https://idp.example.edu/entity-id',
  rejectReplayedAssertions: true,
}
```

## Session Configuration Options

### Required Options

| Option | Type | Description |
|--------|------|-------------|
| `name` | `string` | Name of the session cookie |
| `secret` | `string` | Secret for encrypting session data (32+ chars) |

### Optional Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `cookie.httpOnly` | `boolean` | `true` | Prevent client-side access to cookie |
| `cookie.secure` | `boolean` | `true` | Only send cookie over HTTPS |
| `cookie.sameSite` | `string` | `'lax'` | SameSite cookie attribute |
| `cookie.path` | `string` | `'/'` | Cookie path |
| `cookie.domain` | `string` | `undefined` | Cookie domain |
| `cookie.maxAge` | `number` | `undefined` | Cookie lifetime in seconds. See [Session Lifetime](#session-lifetime) |
| `cookieSizeThreshold` | `number` | `3500` | Warn when cookie exceeds this size |

### Session Lifetime

A session ends at the earliest of three limits:

| Limit | Default | How to change it |
|-------|---------|------------------|
| Cookie `Max-Age` | 14 days (minus 60 seconds) for the encrypted cookie | `cookie.maxAge` or `ADAPT_AUTH_SESSION_EXPIRES_IN` |
| Sealed data expiry | 14 days after the session was last saved | Not configurable |
| `Session.expiresAt` | `0` (no limit) | Set it with `updateSession()` |

What this means in practice:

- **The default is not a browser-session cookie.** Without `cookie.maxAge`, the encrypted cookie stays for 14 days, even after the browser closes. Set `cookie.maxAge` if you need a shorter lifetime.
- **14 days is the maximum.** The sealed data expires 14 days after it was last saved, whatever `cookie.maxAge` says. A larger value only keeps an expired cookie in the browser.
- **Saving restarts the 14 days.** `createSession()`, `updateSession()` and `refreshSession()` all re-seal the cookie, so calling `refreshSession()` on each request gives a sliding session.
- **The JS-readable `<name>-session` cookie** uses `cookie.maxAge` when it is set. Without it, that cookie ends when the browser closes while the encrypted cookie remains. So after a browser restart, client-side `isAuthenticated()` can report `false` while the server still accepts the session.

```typescript
// Sessions last at most 8 hours
session: {
  name: 'adapt-auth-session',
  secret: process.env.ADAPT_AUTH_SESSION_SECRET!,
  cookie: { maxAge: 8 * 60 * 60 },
}
```

## Callback Functions

The SDK supports several callback functions for customizing behavior:

### Profile Mapping

```typescript
callbacks: {
  mapProfile: async (profile) => {
    // Transform SAML profile to your User object
    return {
      id: profile.encodedSUID,
      email: `${profile.userName}@stanford.edu`,
      name: `${profile.firstName} ${profile.lastName}`,
      department: profile.department,
      // Add any custom fields
    };
  }
}
```

### Authentication Events

```typescript
callbacks: {
  signIn: async ({ user, profile }) => {
    // Called when user successfully signs in
    await logAuditEvent('signin', user.id);
    await updateLastLogin(user.id);
  },

  signOut: async ({ session }) => {
    // Called when user signs out
    await logAuditEvent('signout', session.user.id);
  }
}
```

### Session Enhancement

```typescript
callbacks: {
  session: async ({ session, user, req }) => {
    // Enrich session data
    return {
      ...session,
      meta: {
        userAgent: req.headers.get('user-agent'),
        lastActivity: Date.now(),
      }
    };
  }
}
```

## Framework-Specific Configuration

### Next.js

```typescript
// Use createAdaptNext for simplified Next.js integration
import { createAdaptNext } from 'adapt-auth-sdk';

export const auth = createAdaptNext({
  // ... configuration
});
```

### Express.js

```typescript
// Use individual classes for Express.js
import { SAMLProvider, SessionManager, createExpressCookieStore } from 'adapt-auth-sdk';

const samlProvider = new SAMLProvider({
  // SAML configuration
});

// Create session manager per request
app.use((req, res, next) => {
  const cookieStore = createExpressCookieStore(req, res);
  req.sessionManager = new SessionManager(cookieStore, {
    // Session configuration
  });
  next();
});
```

### Web API / Other Frameworks

```typescript
import { SAMLProvider, SessionManager, createWebCookieStore } from 'adapt-auth-sdk';

export async function handler(request: Request): Promise<Response> {
  const response = new Response();
  const cookieStore = createWebCookieStore(request, response);

  const sessionManager = new SessionManager(cookieStore, {
    // Session configuration
  });

  // ... handle request

  return response;
}
```

## Best Practices

1. **Use environment variables** for sensitive configuration
2. **Set strong session secrets** (use a password manager)
3. **Use HTTPS in production** (required for secure cookies)
4. **Monitor cookie sizes** to prevent browser compatibility issues
5. **Implement proper error handling** for configuration failures
