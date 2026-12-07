FROM node:18-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY public ./public
COPY src ./src

# CRA reads these at build time
ARG PUBLIC_URL=/container-scanner
ENV PUBLIC_URL=$PUBLIC_URL
ENV REACT_APP_API_URL=$PUBLIC_URL/api
RUN npm run build


FROM nginx:alpine
COPY --from=builder /app/build /usr/share/nginx/html/container-scanner
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 3000
CMD ["nginx", "-g", "daemon off;"]
