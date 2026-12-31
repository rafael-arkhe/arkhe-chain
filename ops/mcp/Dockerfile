FROM docker.io/library/node:24-alpine
WORKDIR /app
COPY integrations/mcp-server/package.json ./package.json
COPY integrations/mcp-server/src ./src
USER node
ENV MCP_PORT=8787
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD node -e "fetch('http://127.0.0.1:8787/readyz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "src/index.js"]
