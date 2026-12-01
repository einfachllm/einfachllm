# The load-test fake LLM: a small static-ish binary on a slim base.
# Build context: loadtest/fake-llm.
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN useradd --create-home --uid 10001 app
COPY --from=build /src/target/release/fake-llm /usr/local/bin/fake-llm
COPY profiles.json /etc/fake-llm/profiles.json
ENV FAKE_PROFILES=/etc/fake-llm/profiles.json \
    FAKE_PORT=9000
USER app
EXPOSE 9000
CMD ["fake-llm"]
