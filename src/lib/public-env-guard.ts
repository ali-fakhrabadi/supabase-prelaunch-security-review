/**
 * Build-time guard: Next.js inlines every NEXT_PUBLIC_ variable into the JavaScript it sends to
 * browsers. This refuses names that look like secrets and values that are Supabase service-role
 * keys, whatever the name. Used by next.config.ts, so `next build` fails instead of shipping one.
 */
const SECRET_NAME = /SERVICE_ROLE|SECRET|PRIVATE|PASSWORD/;

function jwtRole(value: string): unknown {
  const parts = value.split(".");
  if (parts.length !== 3) return undefined;
  try {
    return (JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as { role?: unknown }).role;
  } catch {
    return undefined;
  }
}

export function secretsInPublicEnv(env: Record<string, string | undefined>): string[] {
  return Object.entries(env)
    .filter(([name, value]) => name.startsWith("NEXT_PUBLIC_") && value)
    .filter(([name, value]) => SECRET_NAME.test(name) || jwtRole(value!) === "service_role" || /^(sk|rk)_(live|test)_|^whsec_/.test(value!))
    .map(([name]) => name);
}

export function assertNoSecretsInPublicEnv(env: Record<string, string | undefined> = process.env): void {
  const names = secretsInPublicEnv(env);
  if (names.length > 0) {
    throw new Error(`Refusing to build: ${names.join(", ")} would be sent to every browser. Keep secrets in server-only variables.`);
  }
}
