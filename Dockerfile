# syntax=docker/dockerfile:1

# --- Этап сборки: Maven + JDK 21, собираем fat-jar ---
FROM maven:3.9.9-eclipse-temurin-21 AS build
WORKDIR /build

# Сначала pom — чтобы слой с зависимостями кэшировался отдельно от исходников
COPY pom.xml .
RUN mvn -B -q -fn dependency:go-offline

COPY src ./src
RUN mvn -B -q -DskipTests clean package

# --- Этап запуска: только JRE и готовый jar ---
FROM eclipse-temurin:21-jre
WORKDIR /app

# Запуск от непривилегированного пользователя
RUN useradd -r -u 1001 sast
COPY --from=build /build/target/sast-llm-app-0.1.0.jar app.jar
COPY samples ./samples

# Каталог БД H2 — во внешнем томе, права пользователю приложения
RUN mkdir -p /app/data && chown -R sast:sast /app
USER sast

VOLUME ["/app/data"]
EXPOSE 8080

ENV SAST_LLM_PROVIDER=auto \
    SAST_LLM_MODEL=claude-opus-5-5

HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=5 \
  CMD ["sh","-c","wget -qO- http://localhost:8080/api/health || exit 1"]

ENTRYPOINT ["java","-jar","app.jar"]
