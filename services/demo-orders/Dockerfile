FROM maven:3.10.2-eclipse-temurin-27 AS builder
WORKDIR /build
COPY pom.xml .
COPY src src
RUN mvn -B clean package -DskipTests && cp target/*.jar /build/app.jar

FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
RUN addgroup -S app && adduser -S app -G app && apk upgrade --no-cache && apk add --no-cache curl
COPY --from=builder --chown=app:app /build/app.jar /app/app.jar
USER app:app
ENTRYPOINT ["java", "-XX:+UseContainerSupport", "-XX:MaxRAMPercentage=70.0", "-jar", "/app/app.jar"]
