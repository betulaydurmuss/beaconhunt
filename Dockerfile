FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/beaconhunt ./cmd/beaconhunt

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/beaconhunt /usr/local/bin/beaconhunt
USER nonroot:nonroot
EXPOSE 8741
ENTRYPOINT ["/usr/local/bin/beaconhunt"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8741", "-allow-remote"]
