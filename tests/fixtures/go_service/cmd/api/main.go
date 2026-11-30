package main

import (
	"database/sql"
	"net/http"
	"os"

	"example.com/ordersvc/internal/orders"
	"example.com/ordersvc/internal/routes"
	"github.com/redis/go-redis/v9"
)

func healthHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func main() {
	dsn := os.Getenv("DATABASE_URL")
	db, _ := sql.Open("postgres", dsn)
	rdb := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
	svc := orders.NewService(db, rdb, &http.Client{})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", healthHandler)
	routes.Register(mux, svc)
	_ = http.ListenAndServe(":8080", mux)
}
