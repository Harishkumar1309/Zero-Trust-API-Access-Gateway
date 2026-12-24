# Multi-stage Dockerfile for ZeroGate backend modules
# Build with: docker build --build-arg MODULE=zerogate-management -t zerogate-management ./backend
# Or:         docker build --build-arg MODULE=zerogate-gateway -t zerogate-gateway ./backend

FROM maven:3.9.9-eclipse-temurin-21 AS builder
ARG MODULE=zerogate-gateway
WORKDIR /build

COPY pom.xml ./
COPY zerogate-common/pom.xml zerogate-common/
COPY zerogate-management/pom.xml zerogate-management/
COPY zerogate-gateway/pom.xml zerogate-gateway/

RUN mvn -B -q -pl ${MODULE} -am dependency:go-offline || true

COPY zerogate-common/src zerogate-common/src
COPY zerogate-management/src zerogate-management/src
COPY zerogate-gateway/src zerogate-gateway/src

RUN mvn -B -pl ${MODULE} -am clean package -DskipTests && \
    cp ${MODULE}/target/*.jar /build/app.jar

FROM eclipse-temurin:21-jre-alpine AS runtime
WORKDIR /app

RUN addgroup -S zerogate && adduser -S zerogate -G zerogate && \
    apk upgrade --no-cache && apk add --no-cache curl

COPY --from=builder --chown=zerogate:zerogate /build/app.jar /app/app.jar

USER zerogate:zerogate

ENV JAVA_OPTS="-XX:+UseContainerSupport -XX:MaxRAMPercentage=75.0 -Djava.security.egd=file:/dev/./urandom"

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/app.jar"]
