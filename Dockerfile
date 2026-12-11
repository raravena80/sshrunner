FROM golang:1.23-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -ldflags "-s -w" -o /out/sshrunner .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates openssh-client
COPY --from=builder /out/sshrunner /usr/bin/sshrunner

ENTRYPOINT ["sshrunner"]
