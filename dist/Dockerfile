FROM node:20-alpine
WORKDIR /app
COPY package.json index.js README.md resource-lock.json ./
RUN mkdir -p /app/runtime && chown -R node:node /app
USER node
EXPOSE 3000
CMD ["node", "index.js"]
