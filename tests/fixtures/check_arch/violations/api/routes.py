from billing.service import charge
from fastapi import FastAPI

app = FastAPI()


@app.get("/orders")
def create_order():
    return charge("order-1")


@app.get("/orphan")
def orphan_handler():
    return {"status": "unused"}
