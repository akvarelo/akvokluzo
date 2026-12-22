# akvokluzo as a static binary in a distroless image.
# Build: podman build -t akvokluzo:dev .
# Run:   podman run --rm -p 8091:8091 -v akvokluzo:/data akvokluzo:dev -db /data/akvokluzo.db

FROM docker.io/library/golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=0.1.0-dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ ./cmd/akvokluzo && \
    mkdir -p /out/data /out/vector

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/akvokluzo /usr/local/bin/
# New named volumes on /data and /vector take this owner.
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build --chown=65532:65532 /out/vector /vector
EXPOSE 8091
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/akvokluzo"]
CMD ["-db", "/data/akvokluzo.db"]
