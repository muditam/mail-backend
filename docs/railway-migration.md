# Railway migration preparation

This branch prepares the backend for a later deployment. Nothing is deployed by these files.

## Build and service settings

Railway detects the root Dockerfile. It compiles with Node 24 and ships compiled JavaScript with production dependencies. The container runs as the node user. Secrets and local environment files are excluded from the build context. No persistent volume is required for this application. Mail lives in Stalwart and application records live in MongoDB.

Configure the Railway service with these settings before its first deployment.

| Setting | Value |
| --- | --- |
| Source branch | migration/railway |
| Root directory | Backend repository root |
| Builder | Dockerfile |
| Start command override | Leave empty to use the Dockerfile command |
| Health check path | /ready |
| Health check timeout | 120 seconds |
| Replicas | 1 |
| Serverless / sleeping | Disabled |
| Deployment draining time | 120 seconds |
| Restart policy | On failure, bounded retries |

Railway supplies PORT. The image sets HOST=0.0.0.0 and NODE_ENV=production. Explicit service variables take precedence. The image defaults SEND_RETRY_WORKER_ENABLED=false so an initial inspection deployment does not claim retry jobs. Enable it explicitly on the deployment intended to process retries. This switch only controls background retries. Sending mail can still create retry records when the switch is false.

Use Dockerfile deployment and dashboard settings. Railway's current documentation deprecates railway.json and railway.toml for new services, so this repository does not introduce either format. Dashboard settings are not applied by the Dockerfile. They must be configured on the service.

## Environment configuration

Supply the existing Stalwart endpoint variables, OAuth client variables, APP_ORIGIN, SESSION_ENCRYPTION_KEY, MONGODB_URI and MONGODB_DB_NAME. Copy optional INTERNAL_EMAIL_DOMAINS, IT_REPORT_EMAIL and retry policy values as appropriate.

For staging use an isolated MongoDB database, a separate encryption key and designated test accounts. Use a staging browser origin and the corresponding validated OAuth configuration when exercising browser flows. Do not copy production data for these tests. A disabled worker does not make an API connected to production MongoDB read-only.

For the eventual production cutover preserve the production database, exact encryption key, OAuth settings and public browser origin. Preserve SESSION_IDLE_MINUTES=0 and SESSION_ABSOLUTE_HOURS=720. Do not change the expiry dates of existing sessions. Verify MongoDB and Stalwart network access from Railway.

New application controls are optional for compatibility with existing deployments.

| Variable | Values and behavior |
| --- | --- |
| SEND_RETRY_WORKER_ENABLED | Literal true or false. Unset preserves existing enabled behavior outside the container image. |
| SHUTDOWN_TIMEOUT_SECONDS | Integer 1–300. Default 90 seconds. |

## Shutdown behavior

On SIGTERM or SIGINT the application stops starting background work, stops accepting new HTTP connections through Fastify close, and waits for active HTTP requests, a retry operation and cleanup work. MongoDB closes after that work finishes. Repeated signals share the same shutdown operation.

The application exits with code 0 after a clean shutdown. It exits with code 1 on failure or after its deadline. Railway's draining window must exceed the application timeout. If a provider request cannot be confirmed during termination, existing retry uncertainty rules apply. Shutdown does not cancel a mail accepted by Stalwart or make uncertain sends safe to replay.

## Validation before cutover

Run npm run check, npm run build and npm test. When Docker is available build the image and verify /ready against an isolated database. Test login, CSRF, existing session continuity, refresh coordination, attachments and delivery retry behavior in staging. Verify shutdown under active traffic and inspect uncertain jobs after an interrupted submission.

The /ready route checks MongoDB, not Stalwart. Railway deployment checks do not replace ongoing monitoring. Add Railway logs to the local observatory before production cutover.

During cutover change Vercel BACKEND_BASE_URL to the Railway HTTPS origin and redeploy the proxy configuration. Keep the public webmail origin stable. Coordinate Heroku and Railway workers deliberately. MongoDB job claims remain authoritative during overlap. Keep a tested routing rollback to Heroku and review active jobs before stopping a process.

## References

- https://docs.railway.com/infrastructure-as-code
- https://docs.railway.com/deployments/healthchecks
- https://docs.railway.com/deployments/deployment-teardown

## Local verification completed

The TypeScript check and production build passed. All 109 backend tests passed, including six new lifecycle and configuration tests. A local Docker image built successfully and ran against a disposable MongoDB instance. The container returned 200 for /ready and /health, ran as a non-root user, contained no /app/.env, logged its worker as disabled and completed SIGTERM shutdown with exit code 0. The test container and disposable database were removed afterwards.

These checks do not establish connectivity from Railway to the production database or VPS. Those checks belong to the later staging deployment.
