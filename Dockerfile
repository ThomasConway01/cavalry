# Written by Thomas Conway
#
# A relay in a container. Its key lives in /data, keep that in a volume.
#
#     docker build -t cavalry .
#     docker run -d -p 7474:7474 -v cavalry:/data cavalry relay --open
FROM rust:1-alpine AS build
WORKDIR /src
COPY . .
RUN apk add --no-cache musl-dev && cargo build --locked --release

FROM scratch
COPY --from=build /src/target/release/cavalry /cavalry
ENV CAVALRY_HOME=/data
VOLUME /data
EXPOSE 7474
ENTRYPOINT ["/cavalry"]
CMD ["relay", "--open"]
