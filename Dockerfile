# Relay+front image. The agent is distributed as a plain binary and does
# not need a container (DESIGN principle 1); this image is only one
# convenient way to run the rendezvous.
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /out/rdvsh ./cmd/rdvsh

FROM alpine:3.20
RUN adduser -D -H bridge
COPY --from=build /out/rdvsh /usr/local/bin/rdvsh
USER bridge
VOLUME ["/state"]
EXPOSE 8765
ENTRYPOINT ["/usr/local/bin/rdvsh", "relay", "-state-dir", "/state"]
