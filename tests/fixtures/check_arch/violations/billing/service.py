from orders.service import record_order


def charge(order_id: str) -> dict[str, str]:
    return record_order(order_id)


def notify(order_id: str) -> str:
    return f"notified:{order_id}"
