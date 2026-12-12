import json
import os
import sqlite3
from typing import Any, Dict, List
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

app = FastAPI(title="Jordan Cyber Knights - Security Gateway Backend")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = os.path.join("backend", "security_reports.db")
DASHBOARD_HTML = os.path.join("dashboard", "index.html")


def init_db() -> None:
    os.makedirs("backend", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT,
            repository TEXT,
            branch TEXT,
            commit_sha TEXT,
            author TEXT,
            commit_message TEXT,
            decision TEXT,
            total_findings INTEGER,
            blocking_count INTEGER,
            timestamp TEXT,
            payload_json TEXT
        )
        """
    )
    conn.commit()
    conn.close()


init_db()


class ConnectionManager:
    def __init__(self) -> None:
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: Dict[str, Any]) -> None:
        dead_connections: List[WebSocket] = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                dead_connections.append(connection)
        for dead in dead_connections:
            self.disconnect(dead)


manager = ConnectionManager()


@app.get("/")
async def serve_dashboard():
    return FileResponse(DASHBOARD_HTML)


@app.get("/api/reports")
async def get_all_reports() -> List[Dict[str, Any]]:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, payload_json FROM reports ORDER BY id DESC LIMIT 50"
    )
    rows = cursor.fetchall()
    conn.close()

    results = []
    for row_id, payload_str in rows:
        item = json.loads(payload_str)
        item["db_id"] = row_id
        results.append(item)
    return results


@app.post("/api/reports")
async def receive_report(report: Dict[str, Any]) -> Dict[str, Any]:
    eval_data = report.get("policy_evaluation", {})
    decision = report.get("decision") or eval_data.get("decision", "UNKNOWN")
    total_findings = eval_data.get("total_findings", 0)
    blocking_count = eval_data.get("blocking_findings_count", 0)

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO reports (
            run_id, repository, branch, commit_sha, author,
            commit_message, decision, total_findings, blocking_count,
            timestamp, payload_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            report.get("run_id"),
            report.get("repository"),
            report.get("branch"),
            report.get("commit_sha"),
            report.get("author", "developer"),
            report.get("commit_message", "Code push"),
            decision,
            total_findings,
            blocking_count,
            report.get("timestamp"),
            json.dumps(report, ensure_ascii=False),
        ),
    )
    report_id = cursor.lastrowid
    conn.commit()
    conn.close()

    report["db_id"] = report_id
    # Broadcast live update to all connected Manager Dashboards
    await manager.broadcast({"type": "NEW_REPORT", "data": report})
    return {"status": "stored", "id": report_id, "decision": decision}


@app.websocket("/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)