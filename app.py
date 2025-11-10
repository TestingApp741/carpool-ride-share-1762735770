import os
import sys
import argparse
import random
from pathlib import Path
from flask import Flask, send_from_directory, jsonify, request

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

app = Flask(__name__)

# Configuration
app.config['JSONIFY_PRETTYPRINT_REGULAR'] = False

# Root directory for serving the smoke-test HTML file
BASE_DIR = Path(__file__).resolve().parent
SMOKE_TEST_HTML = "test_index.html"


@app.route("/", methods=["GET"])
def serve_smoke_test():
    """
    Serve the smoke-test HTML file from the base directory.
    This allows previewing the UI without requiring Flask static folders.
    """
    file_path = BASE_DIR / SMOKE_TEST_HTML
    if not file_path.is_file():
        return (
            "<h1>Smoke test file not found</h1>"
            f"<p>Expected file at: {file_path}</p>",
            404,
        )
    return send_from_directory(BASE_DIR, SMOKE_TEST_HTML)


@app.route("/api/health", methods=["GET"])
def health_check():
    """
    Health check endpoint for automated monitoring.
    Returns a simple JSON indicating the service is running.
    """
    return jsonify({"status": "ok"}), 200


def parse_cli_args():
    parser = argparse.ArgumentParser(description="Run the Carpool Flask server.")
    parser.add_argument(
        "--host",
        type=str,
        default="0.0.0.0",
        help="Host IP address to listen on (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        help="Port number to listen on (overrides environment variables)",
    )
    return parser.parse_args()


def get_server_port(cli_port: int | None) -> int:
    """
    Determine the port to run the server on.
    Priority:
    1. CLI argument --port
    2. PREVIEW_SERVER_PORT environment variable
    3. PORT environment variable
    4. Random available port between 1024 and 65535
    """
    if cli_port is not None:
        return cli_port

    for env_var in ("PREVIEW_SERVER_PORT", "PORT"):
        port_str = os.getenv(env_var)
        if port_str and port_str.isdigit():
            port = int(port_str)
            if 1024 <= port <= 65535:
                return port

    # Fallback to a random port in the ephemeral range
    return random.randint(1024, 65535)


if __name__ == "__main__":
    args = parse_cli_args()
    host = args.host
    port = get_server_port(args.port)

    # Run the Flask app with debug=False to avoid multiprocessing semaphore leaks
    app.run(host=host, port=port, debug=False)