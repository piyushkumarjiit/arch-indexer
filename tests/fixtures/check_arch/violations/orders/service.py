from billing.service import notify


def record_order(order_id: str) -> dict[str, str]:
    return {"status": notify(order_id)}
