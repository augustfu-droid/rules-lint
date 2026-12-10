FROM node:20-alpine
WORKDIR /app
COPY package.json package-lock.json ./
COPY bin ./bin
COPY src ./src
CMD ["node", "bin/rules-lint.mjs", "mcp"]
