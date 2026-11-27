# Non-root production container for instant Cloud Run / Docker deployment
FROM node:22-alpine
RUN addgroup -S specforge && adduser -S specforge -G specforge
WORKDIR /app
COPY --chown=specforge:specforge package.json LICENSE README.md cli.mjs server.mjs ./
COPY --chown=specforge:specforge .kiro ./.kiro
COPY --chown=specforge:specforge packages ./packages
COPY --chown=specforge:specforge apps ./apps
COPY --chown=specforge:specforge mcp-server ./mcp-server
COPY --chown=specforge:specforge adapters ./adapters
COPY --chown=specforge:specforge public ./public
RUN mkdir -p /app/state && chown -R specforge:specforge /app
USER specforge
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4590
EXPOSE 4590
CMD ["node", "server.mjs"]
