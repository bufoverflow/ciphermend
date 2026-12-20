# Playwright 1.66.0 (Noble). The build context contains only reviewed pins
# and the installer. No repository files, credentials or package scripts.
FROM mcr.microsoft.com/playwright@sha256:34fd38488e4367bb217f88795119f8f07eb2822ee8684d7f24d3430945319bbe AS base
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
FROM base AS fetch
WORKDIR /opt/harness
COPY provision.mjs packages.json ./
RUN node provision.mjs && chmod -R a+rX /opt/npm-cache /opt/harness
FROM base
COPY --from=fetch /opt/harness/node_modules/ /opt/harness/node_modules/
COPY --from=fetch /opt/npm-cache/ /opt/npm-cache/
USER 65534:65534
WORKDIR /tmp
RUN --network=none node -e 'const fs=require("node:fs"); const {chromium}=require("/opt/harness/node_modules/playwright-core"); fs.accessSync(chromium.executablePath(),fs.constants.X_OK)'
RUN --network=none node /opt/harness/node_modules/typescript/bin/tsc --version && /opt/harness/node_modules/@esbuild/linux-x64/bin/esbuild --version
