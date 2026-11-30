from orders.repo import save_order


def create_order(item_id: str) -> dict[str, str]:
    return save_order(item_id)
