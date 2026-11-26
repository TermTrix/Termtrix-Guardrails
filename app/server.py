from fastapi import FastAPI, APIRouter, Request
from pathlib import Path
from contextlib import asynccontextmanager
from app.guard.engine import Guardrail
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel
from typing import Literal
import logging

log = logging.basicConfig(level=logging.INFO)

DIR = Path(__file__).parent.resolve()
POLICY_DIR = list(DIR.glob("guard/policies/*.yml"))

@asynccontextmanager
async def lifespan(app: FastAPI):
    guard = Guardrail()
    guard._start_the_engine(policy_files=POLICY_DIR)          # validate + compile all, fail fast, atomic swap
    # log.("loaded %d policies", len(guard.policies))
    app.state.guard = guard
    yield
    
    
    
from types import MappingProxyType
app = FastAPI(lifespan=lifespan)


@app.get("/health")
async def health(req:Request):
    return {"status": True}


class ScanRequest(BaseModel):
    text: str
    category:str # prompt_injection_sql,prompt_injection_jailbreak


@app.post("/v1/chat")
async def chat(body: ScanRequest, request: Request):
    guard: Guardrail = request.app.state.guard
    hit = await run_in_threadpool(guard.scan, text=body.text, category_name=body.category)
    return {"response":"LLM_RESPONE","guard":hit}