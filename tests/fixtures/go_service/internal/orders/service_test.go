package orders

import "testing"

func TestCreateOrder(t *testing.T) {
	svc := NewService(nil, nil, nil)
	if svc == nil {
		t.Fatal("expected service")
	}
}
