# The Howl testnet relayer. Build from the repository root:
#   docker build -f packages/relayer/Dockerfile -t howl-relayer .
# The digest is the multi-platform index, so the same file builds on x86-64 and on arm64.
FROM node:22.24.0-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS build
WORKDIR /repo
RUN npm install --global pnpm@10.24.0
COPY . .
# Only what the relayer needs to run is built, and without type declarations, which take over 1 GB of memory.
RUN pnpm install --frozen-lockfile --ignore-scripts --filter-prod "@hisoka/relayer..." \
  && pnpm --filter-prod "@hisoka/relayer..." exec tsup --no-dts \
  && pnpm --filter @hisoka/relayer deploy --prod --legacy --ignore-scripts /out

FROM node:22.24.0-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
ENV NODE_ENV=production RELAYER_HOST=0.0.0.0 RELAYER_PORT=18950 RELAYER_STATE_DIR=/state
WORKDIR /app
COPY --from=build /out/package.json ./
COPY --from=build /out/node_modules ./node_modules
COPY --from=build /out/dist/main.js ./dist/
# A fresh volume mounted here takes this owner and mode.
RUN install -d -o node -g node -m 700 /state
VOLUME /state
USER 1000:1000
EXPOSE 18950
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=60s --timeout=15s --start-period=30s --retries=3 \
  CMD ["node", "-e", "fetch(`http://127.0.0.1:${process.env.RELAYER_PORT}/v1/info`).then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]
ENTRYPOINT ["node", "dist/main.js"]
