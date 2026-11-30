package routes

import (
	"net/http"

	"example.com/ordersvc/internal/orders"
)

// Register attaches order HTTP routes to the server mux.
func Register(mux *http.ServeMux, svc *orders.Service) {
	mux.HandleFunc("POST /orders", svc.CreateOrder)
	mux.HandleFunc("GET /orders/{id}", svc.GetOrder)
}
