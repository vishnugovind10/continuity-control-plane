"""Start the local synthetic API host: python examples/reference_api_host.py."""

import uvicorn

from continuity.reference_host import build_demo_app

if __name__ == "__main__":
    app, demo_token = build_demo_app()
    print(f"Synthetic local bearer token: {demo_token}", flush=True)
    print("Listening on http://127.0.0.1:8000; fixture execution does not move assets.", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=8000)
