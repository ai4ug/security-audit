# BaaS and Full-Stack Frameworks Hunting

#### When to use this file

Reach for this file when the target uses a Backend-as-a-Service (Supabase/PostgREST, Firebase/Firestore, Appwrite, PocketBase, Amplify, Convex) or a full-stack web framework that blurs the server/client boundary (Next.js App Router, Remix, SvelteKit, Nuxt, Astro, tRPC, SolidStart). In these stacks the browser often talks directly to a data plane governed by declarative rules, and server functions are synthesized from file conventions or `"use server"` directives.

Use this alongside `ATTACK-CLASSES.md`, `WEB-PROTOCOL-AND-AUTH.md`, `CLIENT-SIDE.md`, and `DATA-ISOLATION-AND-LIFECYCLE.md`. Split large targets by BaaS policies/functions, server actions/loaders, middleware/routing, and client bundle boundaries.

## Core discipline (include in every agent prompt for this domain)

```
- When the browser holds a BaaS anon/public key, the database or storage rules ARE the application backend. Audit every table, view, RPC, and bucket reachable with that key as a public HTTP endpoint.
- A Next.js/React Server Action, Remix action, or SvelteKit form action is a public POST endpoint callable with arbitrary JSON/FormData arguments, regardless of what the UI renders.
- Middleware is not a complete access-control layer unless it covers every route variant, data-fetch path, server-action POST, rewrite, and static/ISR cache path that reaches the resource.
- Distinguish public configuration (anon keys, Firebase project config, public NEXT_PUBLIC_ identifiers) from server secrets (service-role keys, admin SDK credentials, signing secrets). A public anon key is a finding only when the policies behind it allow unauthorized reads, writes, or RPC execution.
- Classify as `confirmed` only when in-repo schema, migrations, rules, or route code establish the missing boundary. Use `needs_validation` when policies live only in a hosted dashboard not exported to the repository.
```

## BaaS, PostgREST, and declarative-rule attack classes (subagent_type: `general`)

**RLS disabled, missing policy, or permissive `USING (true)` / `WITH CHECK (true)`**
A table in an exposed schema (`public` in Supabase/PostgREST) has Row-Level Security disabled, lacks `WITH CHECK` on `INSERT`/`UPDATE` so callers can forge `user_id`/`tenant_id`/`role`, or grants broad access to `anon` or `authenticated` roles. Check migrations for tables created without `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` and policies that check `USING` without `WITH CHECK`.

**`SECURITY DEFINER` RPC and database-function privilege escalation**
A Postgres function or BaaS RPC runs as its definer (superuser/owner), is executable by `PUBLIC`, `anon`, or `authenticated`, and either omits caller/tenant checks (`auth.uid()`), trusts a caller-passed `user_id` parameter instead of the session claim, or fails to pin `search_path`. Verify `REVOKE EXECUTE ... FROM PUBLIC, anon` in migrations.

**Service-role or admin SDK client used with untrusted caller context**
Server routes create a service-role or admin client that bypasses RLS/security rules, then filter queries using caller-supplied IDs, headers, or unverified JWT payloads instead of binding the query to the verified session user and tenant.

**User-mutable identity claims trusted in policies (`user_metadata` vs `app_metadata`)**
Policies or server handlers read role, tenant, or plan flags from `auth.jwt() -> 'user_metadata'` (or client-writable profile tables/Firestore documents) that an authenticated user can update directly through `supabase.auth.updateUser()` or client SDK writes. Authorization claims must come from server-only `app_metadata` or protected tables.

**Firestore / Realtime Database / Storage rule bypass**
Rules check `request.auth != null` without verifying resource ownership (`resource.data.ownerId == request.auth.uid`), allow arbitrary field updates (`request.resource.data` not restricted with `.diff(...).affectedKeys().hasOnly(...)`) so callers can self-assign `isAdmin`/`role`/`credits`, or trust unvalidated path segments/`get()` lookups across collections.

**Exposed views, materialized views, and foreign tables bypassing RLS**
Views in exposed schemas default to owner privileges in many Postgres versions unless `security_invoker = true` is set, exposing underlying RLS-protected rows to `anon`/`authenticated` PostgREST queries.

## Full-stack framework and Server Action attack classes (subagent_type: `general`)

**Unauthenticated or under-authorized Server Actions (`"use server"`)**
Every exported `"use server"` function (or inline server action passed to a client component) compiles to a directly reachable endpoint. Check whether the action verifies the current session and resource ownership inside the function body rather than assuming only an authenticated page can render the form that calls it, and check bound arguments (`.bind(null, id)`) that are serialized to the client and echoed back without integrity protection unless signed or re-authorized.

**Middleware-only authorization bypassed by direct data or action requests**
Authorization enforced only in `middleware.ts` or layout components is skipped when a route matcher misses a path prefix, dynamic segment, API route, or Server Action invocation, or when layout rendering runs in parallel with page data loaders that execute before a layout redirect takes effect.

**Server-to-client serialization and `NEXT_PUBLIC_` / `PUBLIC_` secret leakage**
Full database rows (containing password hashes, API keys, billing tokens, internal notes, or other tenants' fields) are passed from a Server Component, `loader`, or `load` function as props to a `"use client"` component or returned in serialized page data (`__NEXT_DATA__`, RSC flight payloads), or server secrets are accidentally prefixed with `NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`, or `NUXT_PUBLIC_`.

**SSR / ISR / Edge cache cross-user data bleed**
A route, loader, or `fetch()` call that reads cookies, headers, or user session state is cached across users because `revalidate`, `force-static`, shared cache headers, or module-scope singleton state stores user-specific data outside the request lifecycle.

** hydration, redirect, and open-redirect confusion in framework actions**
Framework `redirect()` or callback handlers trust `next`, `returnTo`, `callbackUrl`, or `Origin`/`Host` headers to send users or OAuth tokens to external origins, or throw redirect control-flow exceptions inside `try/catch` blocks that swallow or misroute the failure path.

## Universal moves (apply across the above)

- Inventory every exposed schema object (tables, views, functions, storage buckets) from SQL migrations and compare each against RLS enablement, policy predicates (`USING` and `WITH CHECK`), and `GRANT`/`REVOKE` statements.
- Grep for every `"use server"`, `action`, `loader`, `publicProcedure`, and service-role/admin client instantiation. Treat each as an independent public entrypoint and verify authentication, input validation, and tenant/owner binding inside the handler itself.
- Trace what crosses the Server-to-Client boundary: check every prop passed into a `"use client"` component and every object returned from a framework loader.

## Validation rules (apply before reporting ANY finding here)

1. Name the entrypoint (table/view/RPC/bucket or server action/loader/route), the caller's role (`anon`, `authenticated`, or unauthenticated HTTP client), the missing check, and the unauthorized read, write, or privilege gain.
2. For BaaS findings, cite the exact migration, schema file, or rules file. If RLS or storage rules are configured outside the repo, record `needs_validation` and state the exact policy query or dashboard check required.
3. For Server Action or loader findings, show that the function is exported/reachable and that no in-function session + ownership check blocks the call.
4. For serialization leaks, prove the sensitive field is present on the object returned to the client boundary (not stripped by a DTO/`select` clause) and reaches a lower-trust reader.
5. Return `confirmed` only with a complete source trace and bounded local verification. Return `needs_validation` when hosted BaaS rules, edge middleware deployment, or runtime environment bindings are not in the repository.

