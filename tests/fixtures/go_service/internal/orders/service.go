package orders

import (
	"database/sql"
	"net/http"

	"github.com/redis/go-redis/v9"
)

// OrderRepository persists order records.
type OrderRepository interface {
	Save(id string) error
}

// Service implements OrderRepository and coordinates order creation.
type Service struct {
	db         *sql.DB
	cache      *redis.Client
	httpClient *http.Client
}

// NewService constructs a Service.
func NewService(db *sql.DB, cache *redis.Client, httpClient *http.Client) *Service {
	return &Service{db: db, cache: cache, httpClient: httpClient}
}

// Save stores an order id in SQL.
func (s *Service) Save(id string) error {
	_, err := s.db.Exec("INSERT INTO orders(id) VALUES($1)", id)
	return err
}

// CreateOrder handles POST /orders requests.
func (s *Service) CreateOrder(w http.ResponseWriter, r *http.Request) {
	_ = s.Save("ord-1")
	_ = s.cache.Set(r.Context(), "order:ord-1", "1", 0)
	req, _ := http.NewRequest("POST", "https://payments.example.com/charge", nil)
	_, _ = s.httpClient.Do(req)
	w.WriteHeader(http.StatusCreated)
}

// GetOrder handles GET /orders/{id} requests.
func (s *Service) GetOrder(w http.ResponseWriter, r *http.Request) {
	_, _ = s.db.Query("SELECT id FROM orders")
	w.WriteHeader(http.StatusOK)
}
