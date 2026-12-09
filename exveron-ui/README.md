# Exveron Web UI

Vite + React + TypeScript + Tailwind. Talks to the FastAPI backend (`rag_server.py`)
over the `/api/message` SSE endpoint. All fonts are bundled at build time, so the
built app runs fully offline (air-gap safe).

## Run the built app (no Node needed)
The build output is already in `../webapp/`, which `rag_server.py` serves:

    pip install fastapi uvicorn
    uvicorn rag_server:app --host 0.0.0.0 --port 8000
    # open http://<host>:8000

## Develop / rebuild the UI (needs Node 18+)
    cd exveron-ui
    npm install
    npm run dev      # hot-reload on :5173, proxies /api to :8000
    npm run build    # regenerates ../webapp/  (served by uvicorn)
