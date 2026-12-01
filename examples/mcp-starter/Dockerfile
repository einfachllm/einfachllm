# Example only — see README.md. One file, node built-ins, no build step.
FROM node:26-slim

WORKDIR /app
COPY server.mjs ./

USER node
EXPOSE 9000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||9000)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.mjs"]
