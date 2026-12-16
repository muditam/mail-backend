FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --include=dev
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM node:24-bookworm-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0
# Safe initial Railway default. Enable explicitly after reviewing the target database.
ENV SEND_RETRY_WORKER_ENABLED=false SHUTDOWN_TIMEOUT_SECONDS=90
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=build /app/dist ./dist
USER node
# Direct Node process receives Railway's SIGTERM without an npm wrapper.
CMD ["node", "dist/server.js"]
