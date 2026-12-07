"""Production entrypoint: initialise the database and serve through Waitress."""
import os

from app import app, bootstrap
from waitress import serve

bootstrap()

if __name__ == '__main__':
    port = int(os.getenv('PORT', '5000'))
    threads = int(os.getenv('WEB_THREADS', '8'))
    print(f"Access the web interface at: http://0.0.0.0:{port}")
    serve(app, host='0.0.0.0', port=port, threads=threads)
