# The key-holders, mixers, print office, tally office and the Java checker.
FROM maven:3-eclipse-temurin-25 AS build
RUN git clone -q --depth 1 --branch crypto-primitives-1.6.2.1 -c advice.detachedHead=false https://gitlab.com/swisspost-evoting/crypto-primitives/crypto-primitives.git /swisspost \
 && cd /swisspost && mvn -q install -DskipTests -DskipHashGeneration -Denforcer.skip -Dmaven.javadoc.skip
WORKDIR /src
COPY pom.xml .
COPY src src
RUN mvn -q package -DskipTests

FROM eclipse-temurin:25-jre
RUN apt-get update -q && apt-get install -yq --no-install-recommends softhsm2 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/lib /app/lib
COPY --from=build /src/target/core.jar /app/
COPY holder.sh /app/
ENV JAVA_OPTS="-Xmx384m -XX:+UseSerialGC"
ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -cp '/app/core.jar:/app/lib/*' vote.Main \"$@\"", "vote"]
