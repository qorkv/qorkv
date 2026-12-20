# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p qorkv-server -p qorkv-bench

FROM debian:bookworm-slim
RUN useradd -m -u 10001 qorkv
WORKDIR /qorkv
COPY --from=builder /app/target/release/qorkv-server /usr/local/bin/qorkv-server
COPY --from=builder /app/target/release/qorkv-bench /usr/local/bin/qorkv-bench
COPY config/qorkv.example.toml /qorkv/config/qorkv.toml
RUN sed -i 's/127\.0\.0\.1:/0.0.0.0:/g' /qorkv/config/qorkv.toml && mkdir -p /qorkv/qorkv_data && chown -R qorkv:qorkv /qorkv
USER qorkv
EXPOSE 6381 6382 9121
ENTRYPOINT ["qorkv-server", "--config", "/qorkv/config/qorkv.toml"]
