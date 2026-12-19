FROM node:22-alpine

WORKDIR /app

COPY package*.json ./
RUN npm ci

COPY . .
RUN npm run build

EXPOSE 4100
ENV HOST=0.0.0.0

CMD ["node", "dist/sut/server.js"]
