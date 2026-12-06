"""ASGI entry point.

Run from the backend folder with the virtual environment's interpreter:

    .venv\\Scripts\\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000 --no-server-header

`ExceptionGuard` is the outermost layer. It stops unexpected exceptions from reaching the
server log in raw form and returns a generic 500 response.
"""

from app.api.app_factory import create_app
from app.api.middleware import ExceptionGuard

app = ExceptionGuard(create_app())
