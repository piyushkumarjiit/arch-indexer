from fastapi import FastAPI
from orders.service import create_order

app = FastAPI()


@app.get("/orders")
def list_or_create_orders():
    return create_order("item-1")
