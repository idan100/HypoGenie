FROM golang:1.23-alpine AS build
WORKDIR /app
COPY main.go .
RUN go mod init backend && go build -o backend .

FROM alpine:3.19
COPY --from=build /app/backend /backend
EXPOSE 8080
CMD ["/backend"]
