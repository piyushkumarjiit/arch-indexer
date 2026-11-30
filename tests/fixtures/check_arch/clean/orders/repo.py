import psycopg2


def save_order(item_id: str) -> dict[str, str]:
    conn = psycopg2.connect("dbname=orders")
    conn.close()
    return {"saved": item_id}
