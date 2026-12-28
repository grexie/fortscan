FROM node:22-alpine
WORKDIR /app
COPY package.json tsconfig.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY dist ./dist
USER node
ENV NODE_ENV=production
CMD ["node", "dist/index.js"]
