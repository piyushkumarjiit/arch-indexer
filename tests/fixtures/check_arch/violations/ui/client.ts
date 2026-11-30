export async function loadOrders(): Promise<Response> {
  return fetch("/orders");
}
