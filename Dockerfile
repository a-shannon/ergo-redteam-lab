# syntax=docker/dockerfile:1
FROM eclipse-temurin:17-jre-alpine

LABEL org.opencontainers.image.source="https://github.com/a-shannon/ergo-redteam-lab"
LABEL org.opencontainers.image.description="ErgoScript + compiled ErgoTree AST & live Mainnet P2S security auditor with SARIF 2.1.0 & 25-mutator fuzzing"
LABEL org.opencontainers.image.licenses="MIT"

ARG VERSION=0.5.0
RUN apk add --no-cache curl ca-certificates && \
    mkdir -p /app && \
    curl -fsSL -o /app/ergo-redteam-lab.jar \
      "https://github.com/a-shannon/ergo-redteam-lab/releases/download/v${VERSION}/ergo-redteam-lab-${VERSION}.jar" && \
    apk del curl

WORKDIR /workspace
ENTRYPOINT ["java", "-jar", "/app/ergo-redteam-lab.jar"]
CMD ["--help"]
