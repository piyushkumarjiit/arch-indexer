export async function fetchOrders(): Promise<Response> {
  return fetch("/orders");
}
