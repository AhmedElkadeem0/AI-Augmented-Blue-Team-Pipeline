"""A deliberately vulnerable shop for testing virtual patches. Lab only: keep it on 127.0.0.1 or an internal Docker network.

    uvicorn lab.vulnerable_app:app --host 127.0.0.1 --port 8490
"""
import sqlite3
from urllib.parse import parse_qs

from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""CREATE TABLE products (name TEXT, price TEXT); CREATE TABLE staff (name TEXT, token TEXT);
INSERT INTO products VALUES ('Blue lamp', '10'), ('O''Brien chair', '45'); INSERT INTO staff VALUES ('manager', 'tok-lab-7f3a');""")


async def products(request):        # CWE-89
    try:
        rows = db.execute(f"SELECT name, price FROM products WHERE name LIKE '%{request.query_params.get('q', '')}%'").fetchall()
    except sqlite3.Error as error:
        return JSONResponse({"error": str(error)}, 500)
    return JSONResponse([{"name": a, "price": b} for a, b in rows])


async def admin(request):           # trusts any staff token, however it was obtained
    if request.headers.get("x-staff-token") != "tok-lab-7f3a":
        return JSONResponse({"error": "staff only"}, 403)
    return JSONResponse({"panel": "admin", "revenue": 125000})


async def comment(request):         # CWE-79
    form = parse_qs((await request.body()).decode())
    return HTMLResponse(f"<p>Thanks for your comment: {form.get('text', [''])[0]}</p>")


async def order(request):           # CWE-639: nobody checks whose order it is
    return JSONResponse({"order": request.path_params["n"], "customer": f"customer-{request.path_params['n']}"})


app = Starlette(routes=[Route("/products", products), Route("/admin", admin), Route("/comment", comment, methods=["POST"]), Route("/orders/{n:int}", order)])
