import { Container, getContainer } from "@cloudflare/containers";

// Names of secrets/vars forwarded from the Worker into the FastAPI container.
const ENV_KEYS = [
  "DB_HOST", "DB_PORT", "DB_USER", "DB_PASSWORD",
  "DB_USER_DATABASE", "DB_WORLD_DATABASE", "DB_BILLING_DATABASE", "DB_ITEMS_DATABASE",
  "SESSION_SECRET", "TOTP_ENCRYPTION_KEY", "SESSION_HOURS", "FREE_PREMIUM_DAYS",
  "HISTORY_HOST", "HISTORY_PORT", "HISTORY_HTTPS", "HISTORY_INSECURE_REMOTE", "HISTORY_TOKEN",
];

export class GameCpApi extends Container {
  defaultPort = 8080;
  sleepAfter = "10m";

  constructor(ctx, env) {
    super(ctx, env);
    this.envVars = Object.fromEntries(
      ENV_KEYS.filter((key) => env[key] !== undefined).map((key) => [key, String(env[key])]),
    );
  }
}

export default {
  async fetch(request, env) {
    // A single instance keeps the in-container session revocation store consistent.
    return getContainer(env.GAMECP_API).fetch(request);
  },
};
