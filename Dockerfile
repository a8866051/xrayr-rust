FROM rust:1.100.1-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY tests ./tests
COPY example.yml ./
RUN cargo test --locked --release && cargo build --locked --release && target/release/xrayr-rs check --config example.yml
FROM debian:bookworm-slim
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /app/target/release/xrayr-rs /usr/local/bin/XrayR
ENTRYPOINT ["/usr/local/bin/XrayR","--config","/etc/XrayR/config.yml"]
