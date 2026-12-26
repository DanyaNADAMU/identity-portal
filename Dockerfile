FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/identity-portal ./cmd/identity-portal

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/identity-portal /identity-portal
USER 65532:65532
ENTRYPOINT ["/identity-portal"]
CMD ["serve"]
