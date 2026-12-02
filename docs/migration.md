# Migration Guide

This guide helps you migrate between ADAPT Auth SDK versions.

---

## v2.x → v3.0 Migration

Version 3.0 upgrades the underlying session library to `iron-session` v9 and adds a session ID to every session.

### Summary of Changes

| What Changed | v2.x | v3.0 |
|--------------|------|------|
| Minimum Node.js | 18 | 22.13 |
| `iron-session` | v8 | v9 |
| Unreadable session cookie | `getSession()` returned an empty object | `getSession()` returns `null` |
| Values that are not plain JSON (`Date`, `URL`, `Map`, ...) | Silently converted or dropped | Throws an error when saving |
| Jest tests that load the SDK | Worked with default settings | Need Node.js 24.9+ and `--experimental-vm-modules` |
| `Session.id` | Did not exist | Required, a UUID sealed into every session |
| `sealSession()` input | `Session` | `SessionInput` (`id` optional, generated when omitted) |

### ⚠️ Breaking Change: Node.js 22.13 or Higher

`iron-session` v9 is ESM-only and requires Node.js 22.13 or higher. The SDK's CommonJS build still works, because Node.js 22.13+ can `require()` ES modules natively. Upgrade your runtime (including serverless function runtimes) before upgrading the SDK.

### ⚠️ Breaking Change: Session Data Must Be Plain JSON

`iron-session` v9 refuses to save anything that does not survive a JSON round trip. v2.x converted most of these values or dropped them without telling you. v3.0 throws when the session is saved.

This applies to everything in the session, not just `meta`:

- `meta` passed to `createSession()` or `updateSession()`
- The `user` object, including any `user` returned by a custom `mapProfile` callback
- Data passed to `sealSession()`

| Not allowed | Store instead |
|-------------|---------------|
| `Date` | `Date.now()` or `date.toISOString()` |
| `URL` or any other class instance | A plain object, or a string such as `url.href` |
| `Map`, `Set` | A plain object or an array |
| `BigInt` | A string |
| Functions | Leave them out |
| `NaN`, `Infinity` | `null`, or leave the key out |
| `undefined` inside an array | `null`, or filter it out |

An `undefined` object property is still fine. It is left out, as before.

```typescript
// v2.x: silently stored as a string, read back as a string (not a Date)
await sessionManager.updateSession({ meta: { lastSeen: new Date() } });

// v3.0
await sessionManager.updateSession({ meta: { lastSeen: Date.now() } });
```

A custom `mapProfile` deserves the most attention, because the error happens during login. If it returns a value that is not plain JSON, `createSession()` throws and the SAML callback fails, so nobody can sign in. Avoid spreading the raw SAML `profile` into the user, because it includes functions:

```typescript
// v3.0: throws at login (profile contains functions such as getAssertionXml)
mapProfile: (profile) => ({ ...profile, id: profile.encodedSUID }),

// v3.0: copy only the fields you need
mapProfile: (profile) => ({
  id: profile.encodedSUID,
  email: `${profile.userName}@stanford.edu`,
  name: [profile.firstName, profile.lastName].filter(Boolean).join(' '),
}),
```

The error names the offending value, for example `session.user.profileUrl is a URL`.

### ⚠️ Breaking Change: Jest Tests That Load the SDK

Jest does not use Node.js's own `require()`, so it cannot load the ESM-only `iron-session` with its default settings. Test files that import the SDK, directly or through your own modules, fail with:

```
Must use import to load ES Module: .../node_modules/iron-session/dist/index.js
```

Tests that replace the SDK with a mock factory, such as `jest.mock('@/lib/auth', () => ({ ... }))`, never load it and are not affected.

**On Node.js 24.9 or higher**, run Jest with `--experimental-vm-modules`:

```json
{
  "scripts": {
    "test": "node --experimental-vm-modules --disable-warning=ExperimentalWarning node_modules/jest/bin/jest.js"
  }
}
```

**On Node.js 22**, Jest cannot load `iron-session` even with that flag. Either run your tests on Node.js 24.9+, or [have Jest transform](https://jestjs.io/docs/configuration#transformignorepatterns-arraystring) `iron-session` and its ESM dependencies (`iron-webcrypto`, `uint8array-extras`, `cookie`) by excluding them from `transformIgnorePatterns`.

Other test runners that support ESM natively, such as Vitest, need no changes.

### Behavior Fix: Invalid Cookies Return `null`

When a session cookie could not be decrypted (for example, after rotating `ADAPT_AUTH_SESSION_SECRET`, or if the cookie was tampered with), v2.x `getSession()` returned an empty object with no `user`. Code that checked `if (session)` treated that visitor as signed in. v3.0 returns `null`, which matches the documented return type. `isAuthenticated()` and `getUser()` already behaved correctly.

### New: Session IDs

Every session now has an `id`. See [Session IDs](./advanced-usage.md#session-ids) for details. If you build `Session` objects yourself in TypeScript (for example, test fixtures or mocks), add an `id`, or type them as `SessionInput` when passing them to `sealSession()`. `updateSession()` no longer accepts `id`.

### Existing Sessions Are Preserved

Cookies created by v2.x are readable by v3.0, and cookies created by v3.0 are readable by v2.x. Users stay signed in across the upgrade, and you can roll back without signing anyone out.

### Quick Migration Checklist

- [ ] Run on Node.js 22.13 or higher
- [ ] Make sure session data is plain JSON: no `Date`, `URL`, `Map`, `Set` or other class instances in `meta`, in `user`, or in what a custom `mapProfile` returns
- [ ] If your Jest tests load the SDK, run them on Node.js 24.9+ with `--experimental-vm-modules`
- [ ] If you call `getSession()` directly, make sure you handle `null`
- [ ] Add `id` to any hand-built `Session` objects, or use `SessionInput` with `sealSession()`

---

## v2.0 → v2.1 Migration

Version 2.1 introduces clearer naming conventions to distinguish between the **callback URL** (where the IdP posts SAML responses) and the **final destination** (where users are redirected after authentication).

### Summary of Changes

| What Changed | Old Name | New Name |
|--------------|----------|----------|
| Config: IdP callback origin | `returnToOrigin` | `callbackOrigin` |
| Config: IdP callback path | `returnToPath` | `callbackPath` |
| Login option | `returnTo` | `finalDestination` |
| Authenticate result | `returnTo` | `finalDestination` |
| Environment variable | `ADAPT_AUTH_SAML_RETURN_ORIGIN` | `ADAPT_AUTH_SAML_CALLBACK_ORIGIN` |
| Environment variable | `ADAPT_AUTH_SAML_RETURN_PATH` | `ADAPT_AUTH_SAML_CALLBACK_PATH` |
| RelayState payload | `{ return_to: string }` | `{ entity, returnTo, finalDestination }` |

### ⚠️ Breaking Change: RelayState Payload Structure

If your code manually parses or generates RelayState, be aware of these changes:

```typescript
// v2.0 RelayState payload (snake_case, simple)
interface RelayStatePayload {
  return_to?: string;  // Final destination URL
}

// v2.1 RelayState payload (camelCase, expanded)
interface RelayStatePayload {
  entity?: string;           // SAML entity ID
  returnTo?: string;         // Callback URL (where IdP posts back)
  finalDestination?: string; // Where user goes after auth
}
```

**Key differences:**
- `return_to` → renamed to `finalDestination` (camelCase)
- New `returnTo` field contains the **callback URL** (ACS endpoint), not the final destination
- New `entity` field contains the SAML entity ID
- All keys are now camelCase for consistency

### Why the Change?

The previous naming was confusing because `returnTo` was used for two different concepts:
- **Callback URL**: Where the Identity Provider posts SAML responses back to your app
- **Final Destination**: Where users should be redirected after successful authentication

The new naming makes it clear:
- `callbackOrigin` / `callbackPath` → The URL the IdP posts back to (ACS endpoint)
- `finalDestination` → Where users go after authentication completes

### Configuration Changes

```diff
// lib/auth.ts
export const auth = createAdaptNext({
  saml: {
    issuer: process.env.ADAPT_AUTH_SAML_ENTITY!,
    idpCert: process.env.ADAPT_AUTH_SAML_CERT!,
-   returnToOrigin: process.env.ADAPT_AUTH_SAML_RETURN_ORIGIN!,
-   returnToPath: '/api/auth/acs',
+   callbackOrigin: process.env.ADAPT_AUTH_SAML_CALLBACK_ORIGIN!,
+   callbackPath: '/api/auth/acs',
  },
  session: {
    name: 'adapt-auth-session',
    secret: process.env.ADAPT_AUTH_SESSION_SECRET!,
  },
});
```

### Environment Variable Changes

```diff
# .env.local
ADAPT_AUTH_SAML_ENTITY=your-entity-id
ADAPT_AUTH_SAML_CERT=your-certificate
- ADAPT_AUTH_SAML_RETURN_ORIGIN=https://your-app.com
- ADAPT_AUTH_SAML_RETURN_PATH=/api/auth/acs
+ ADAPT_AUTH_SAML_CALLBACK_ORIGIN=https://your-app.com
+ ADAPT_AUTH_SAML_CALLBACK_PATH=/api/auth/acs
ADAPT_AUTH_SESSION_SECRET=your-secret
```

### Login Route Changes

```diff
// app/api/auth/login/route.ts
export async function GET(request: Request) {
  const url = new URL(request.url);
- const returnTo = url.searchParams.get('returnTo') || '/';
- return auth.login({ returnTo });
+ const destination = url.searchParams.get('returnTo') || '/';
+ return auth.login({ finalDestination: destination });
}
```

### ACS (Callback) Route Changes

```diff
// app/api/auth/acs/route.ts
export async function POST(request: Request) {
- const { user, session, returnTo } = await auth.authenticate(request);
- return Response.redirect(returnTo || '/dashboard');
+ const { user, session, finalDestination } = await auth.authenticate(request);
+ return Response.redirect(finalDestination || '/dashboard');
}
```

### Framework-Agnostic Usage Changes

```diff
// Using SAMLProvider directly
const samlProvider = new SAMLProvider({
  issuer: 'your-entity',
  idpCert: 'cert-data',
- returnToOrigin: 'https://your-app.com',
- returnToPath: '/auth/callback',
+ callbackOrigin: 'https://your-app.com',
+ callbackPath: '/auth/callback',
});

// Login
- const url = await samlProvider.getLoginUrl({ returnTo: '/dashboard' });
+ const url = await samlProvider.getLoginUrl({ finalDestination: '/dashboard' });

// Authenticate
- const { user, returnTo } = await samlProvider.authenticate({ req: request });
+ const { user, finalDestination } = await samlProvider.authenticate({ req: request });
```

### Quick Migration Checklist

- [ ] Update `returnToOrigin` → `callbackOrigin` in configuration
- [ ] Update `returnToPath` → `callbackPath` in configuration (if used)
- [ ] Update `ADAPT_AUTH_SAML_RETURN_ORIGIN` → `ADAPT_AUTH_SAML_CALLBACK_ORIGIN` in environment
- [ ] Update `ADAPT_AUTH_SAML_RETURN_PATH` → `ADAPT_AUTH_SAML_CALLBACK_PATH` in environment (if used)
- [ ] Update `returnTo` → `finalDestination` in `login()` options
- [ ] Update `returnTo` → `finalDestination` in `authenticate()` result destructuring
- [ ] Update any code that manually parses RelayState (structure changed significantly)
- [ ] Search codebase for any remaining `returnTo` references in auth-related code

### TypeScript Type Changes

If you're using TypeScript, the type definitions have been updated:

```typescript
// LoginOptions
interface LoginOptions {
  finalDestination?: string;  // was: returnTo
  [key: string]: unknown;
}

// AuthenticateResult
interface AuthenticateResult {
  user: User;
  profile: SAMLProfile;
  finalDestination?: string;  // was: returnTo
}

// SamlConfig
interface SamlConfig {
  callbackOrigin: string;     // was: returnToOrigin
  callbackPath?: string;      // was: returnToPath
  // ... other fields unchanged
}
```

---

## v1.x → v2.0 Migration

This section helps you migrate from ADAPT Auth SDK v1.x to v2.0.

## Overview of Changes

ADAPT Auth SDK v2.0 introduces significant architectural improvements:

- **Framework Agnostic**: Works with any framework (Next.js, Express, etc.)
- **Cookie-Only Sessions**: No server-side session storage required
- **Enhanced Security**: Built-in CSRF protection and URL sanitization
- **Modern TypeScript**: Full TypeScript rewrite with strict typing
- **Simplified API**: Cleaner, more intuitive interfaces

## Breaking Changes

### 1. Package Installation

```bash
# Remove v1.x
npm uninstall adapt-auth-sdk@1.x

# Install v2.0
npm install adapt-auth-sdk@^2.0
```

### 2. Import Changes

```typescript
// v1.x
import { AdaptAuth } from 'adapt-auth-sdk';

// v2.0
import { createAdaptNext } from 'adapt-auth-sdk';
// or for other frameworks
import { SAMLProvider, SessionManager } from 'adapt-auth-sdk';
```

### 3. Configuration Structure

```typescript
// v1.x
const auth = new AdaptAuth({
  entityId: 'your-entity',
  certificate: 'cert-data',
  sessionSecret: 'secret',
});

// v2.0+
const auth = createAdaptNext({
  saml: {
    issuer: 'your-entity',
    idpCert: 'cert-data',
    callbackOrigin: 'https://your-app.com',
  },
  session: {
    name: 'adapt-auth-session',
    secret: 'secret',
  },
});
```

### 4. Environment Variables

Update your environment variable names:

This section provides a detailed mapping of environment variables from v1.x to v2.0, including which variables are still used, renamed, or no longer needed.

### Required Variables (Must Be Set)

| v1.x Variable | v2.0+ Variable | Status | Notes |
|---------------|---------------|--------|-------|
| `ADAPT_AUTH_SAML_ENTITY` | `ADAPT_AUTH_SAML_ENTITY` | ✅ **Same** | SAML entity ID (required) |
| `ADAPT_AUTH_SAML_CERT` | `ADAPT_AUTH_SAML_CERT` | ✅ **Same** | IdP certificate (required) |
| `ADAPT_AUTH_SESSION_SECRET` | `ADAPT_AUTH_SESSION_SECRET` | ✅ **Same** | Session encryption secret (required) |
| `ADAPT_AUTH_SAML_RETURN_ORIGIN` | `ADAPT_AUTH_SAML_CALLBACK_ORIGIN` | 🔄 **Renamed** | Application base URL (required) |
| `ADAPT_AUTH_SESSION_EXPIRES_IN` | `ADAPT_AUTH_SESSION_EXPIRES_IN` | ✅ **Same** | Session cookie max age in seconds. See [Session Lifetime](./configuration.md#session-lifetime) |


### Optional Variables (Still Supported)

| v1.x Variable | v2.0+ Variable | Status | Notes |
|---------------|---------------|--------|-------|
| `ADAPT_AUTH_SAML_SP_URL` | `ADAPT_AUTH_SAML_SP_URL` | ✅ **Same** | Service Provider login URL |
| `ADAPT_AUTH_SAML_RETURN_PATH` | `ADAPT_AUTH_SAML_CALLBACK_PATH` | 🔄 **Renamed** | ACS path component |
| `ADAPT_AUTH_SAML_DECRYPTION_KEY` | `ADAPT_AUTH_SAML_DECRYPTION_KEY` | ✅ **Same** | Private key for decryption |
| `ADAPT_AUTH_SESSION_NAME` | `ADAPT_AUTH_SESSION_NAME` | ✅ **Same** | Session cookie name |

### Deprecated Variables (No Longer Used)

| v1.x Variable | v2.0+ Equivalent | Status | Migration Notes |
|---------------|-----------------|--------|-----------------|
| `ADAPT_AUTH_SAML_RETURN_URL` | *Not used* | ❌ **Removed** | Use `ADAPT_AUTH_SAML_CALLBACK_ORIGIN` + `ADAPT_AUTH_SAML_CALLBACK_PATH` |
| `ADAPT_AUTH_SESSION_LOGOUT_URL` | *Application logic* | ❌ **Removed** | Handle logout redirects in your app |
| `ADAPT_AUTH_SESSION_UNAUTHORIZED_URL` | *Application logic* | ❌ **Removed** | Handle unauthorized redirects in your app |

### 5. API Methods

All methods are now asynchronous:

```typescript
// v1.x
auth.login(req, res);
auth.callback(req, res);
const user = auth.getUser(req);

// v2.0
await auth.login(request);
await auth.authenticate(request);
const session = await auth.getSession(request);
const user = session?.user;
```

### Handling Removed Functionality

**Logout URL (`ADAPT_AUTH_SESSION_LOGOUT_URL`)**
```typescript
// v1.x: Automatic redirect after logout
ADAPT_AUTH_SESSION_LOGOUT_URL="/login"

// v2.0: Handle in your logout route
export async function POST(request: Request) {
  await auth.logout(request);
  return Response.redirect('/login'); // Handle redirect in your code
}
```

**Unauthorized URL (`ADAPT_AUTH_SESSION_UNAUTHORIZED_URL`)**
```typescript
// v1.x: Automatic redirect for unauthorized requests
ADAPT_AUTH_SESSION_UNAUTHORIZED_URL="/unauthorized"

// v2.0: Handle in middleware or route handlers
export async function GET(request: Request) {
  const session = await auth.getSession(request);
  if (!session) {
    return Response.redirect('/unauthorized'); // Handle in your code
  }
  // ... continue with protected logic
}
```