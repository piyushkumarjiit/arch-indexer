import psycopg2


def load_ui_data():
    conn = psycopg2.connect("dbname=prod")
    return conn
