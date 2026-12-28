from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
import json
import os
import sqlite3
import threading
import time
from collections import deque
from uuid import uuid4, UUID
from pathlib import Path

from fastapi import FastAPI, Request, HTTPException
from .fetcher import normalize_url, redacted, retrieve, FetchError
from .analyze import report

SCHEMA="""
CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY, source TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('queued','running','completed','failed')),
  created REAL NOT NULL, updated REAL NOT NULL, report_json TEXT, error TEXT
);
CREATE INDEX IF NOT EXISTS reports_updated ON reports(updated);
PRAGMA user_version=1;
"""
TTL=24*60*60
MAX_RECORDS=200
MAX_BODY=4096
QUEUE_SIZE=8

class Store:
    def __init__(self,path):
        self.path=Path(path)
    def connect(self):
        db=sqlite3.connect(self.path,timeout=5)
        db.row_factory=sqlite3.Row
        return db
    def init(self):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            db.execute("UPDATE reports SET state='failed', error='worker_restarted', updated=? WHERE state IN ('queued','running')",(time.time(),))
    def create(self,identifier,source):
        now=time.time()
        with self.connect() as db:
            db.execute("DELETE FROM reports WHERE updated<? AND state NOT IN ('queued','running')",(now-TTL,))
            db.execute("DELETE FROM reports WHERE id IN (SELECT id FROM reports WHERE state NOT IN ('queued','running') ORDER BY updated DESC LIMIT -1 OFFSET ?)",(MAX_RECORDS-QUEUE_SIZE,))
            db.execute("INSERT INTO reports(id,source,state,created,updated) VALUES(?,?,'queued',?,?)",(identifier,source,now,now))
    def set(self,identifier,state,document=None,error=None):
        with self.connect() as db:
            db.execute("UPDATE reports SET state=?,updated=?,report_json=?,error=? WHERE id=?",(state,time.time(),json.dumps(document,ensure_ascii=False,allow_nan=False) if document is not None else None,error,identifier))
    def get(self,identifier):
        with self.connect() as db:
            row=db.execute("SELECT * FROM reports WHERE id=? AND (updated>=? OR state IN ('queued','running'))",(identifier,time.time()-TTL)).fetchone()
        if not row:return None
        return {"id":row["id"],"source":row["source"],"state":row["state"],"created_at":row["created"],"updated_at":row["updated"],"error":row["error"],"report":json.loads(row["report_json"]) if row["report_json"] else None}

class Limits:
    def __init__(self):
        self.lock=threading.Lock()
        self.global_hits=deque()
        self.hits={}
    def check(self,key):
        now=time.monotonic()
        with self.lock:
            while self.global_hits and self.global_hits[0]<now-60:self.global_hits.popleft()
            for client in list(self.hits):
                if not self.hits[client] or self.hits[client][-1]<now-60:self.hits.pop(client,None)
            items=self.hits.setdefault(key,deque())
            while items and items[0]<now-60:items.popleft()
            if len(items)>=6 or len(self.global_hits)>=20:
                raise HTTPException(429,"Rate limit reached. Try again in one minute.",headers={"Retry-After":"60"})
            items.append(now);self.global_hits.append(now)

def create_app(db_path=None,fetch=retrieve):
    store=Store(db_path or os.getenv("OSCORE_DB","./data/oscore.sqlite"))
    limits=Limits()
    slots=threading.BoundedSemaphore(QUEUE_SIZE)
    pool=ThreadPoolExecutor(max_workers=1,thread_name_prefix="audit")
    @asynccontextmanager
    async def lifespan(app):
        store.init()
        try:yield
        finally:pool.shutdown(wait=True,cancel_futures=True)
    app=FastAPI(title="OScore",version="0.1.0",lifespan=lifespan)
    @app.middleware("http")
    async def no_store(request,call_next):
        result=await call_next(request)
        result.headers["Cache-Control"]="no-store"
        result.headers["X-Content-Type-Options"]="nosniff"
        return result
    def worker(identifier,url):
        try:
            store.set(identifier,"running")
            store.set(identifier,"completed",report(fetch(url)))
        except FetchError as exc:
            store.set(identifier,"failed",error=exc.code)
        except Exception:
            # Keep exception details, URL and credentials out of persisted results.
            store.set(identifier,"failed",error="audit_failed")
        finally:slots.release()
    @app.get("/health")
    def health():return {"status":"ok","storage":"sqlite"}
    @app.post("/v1/audits",status_code=202,openapi_extra={"requestBody":{"required":True,"content":{"application/json":{"schema":{"type":"object","required":["url"],"additionalProperties":False,"properties":{"url":{"type":"string","maxLength":2048}}}}}}})
    async def start(request:Request):
        limits.check(request.client.host if request.client else "unknown")
        payload=bytearray()
        async for chunk in request.stream():
            if len(payload)+len(chunk)>MAX_BODY:raise HTTPException(413,"Request too large")
            payload.extend(chunk)
        try:
            data=json.loads(payload)
            if not isinstance(data,dict) or set(data)!={"url"}:raise ValueError()
            target=normalize_url(data["url"])
        except FetchError as exc:raise HTTPException(422,exc.code) from None
        except (ValueError,TypeError):raise HTTPException(422,"Expected JSON {url: string}") from None
        if not slots.acquire(blocking=False):raise HTTPException(503,"Audit queue is full. Retry shortly.")
        identifier=str(uuid4())
        try:
            store.create(identifier,redacted(target))
            pool.submit(worker,identifier,target.url)
        except Exception:
            slots.release()
            raise HTTPException(503,"Could not queue audit") from None
        return {"id":identifier,"source":redacted(target),"state":"queued"}
    @app.get("/v1/audits/{identifier}")
    def status(identifier:str):
        try:
            if str(UUID(identifier))!=identifier:raise ValueError()
        except ValueError: raise HTTPException(404,"Report not found") from None
        row=store.get(identifier)
        if not row: raise HTTPException(404,"Report not found or expired")
        return row
    return app

app=create_app()
