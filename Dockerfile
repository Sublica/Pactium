FROM node:24-slim

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY src ./src
COPY bin ./bin
COPY README.md README.zh-CN.md LICENSE SECURITY.md ./

RUN mkdir -p /data && useradd --system --create-home --home-dir /home/pactium pactium && chown -R pactium:pactium /data /app

USER pactium
EXPOSE 7288
VOLUME ["/data"]

CMD ["node", "bin/pactium.mjs", "serve", "--data-dir", "/data", "--host", "0.0.0.0", "--port", "7288", "--max-body-bytes", "1048576"]
