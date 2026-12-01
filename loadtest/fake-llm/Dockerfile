# The load-test fake LLM: a small static-ish binary on a slim base.
# Build context: loadtest/fake-llm.
FROM rust:1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN useradd --create-home --uid 10001 app
COPY --from=build /src/target/release/fake-llm /usr/local/bin/fake-llm
COPY profiles.json /etc/fake-llm/profiles.json
ENV FAKE_PROFILES=/etc/fake-llm/profiles.json \
    FAKE_PORT=9000
USER app
EXPOSE 9000
CMD ["fake-llm"]
