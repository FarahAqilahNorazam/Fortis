import os
import re
from typing import List, Dict, Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from .. import rag, store, soc_brief
from .. import report_intent as ri
from ..config import settings
from ..condense import condense_query
from ..rag import ROLE_PRESETS
from ..cve_lookup import lookup_cve
from ..structured import FORMAT_INSTRUCTIONS, REPAIR_INSTRUCTIONS, detect_structured_output_request, reply_has_valid_diagram, is_valid_gfm_table
from .report import generate_report_result
from engine import chat, chat_stream

router = APIRouter(prefix="/chat", tags=["chat"])


class ChatRequest(BaseModel):
    engagement_id: str
    message: str
    history: Optional[List[Dict[str, str]]] = None
    role: Optional[str] = None


def _require_engagement(engagement_id: str) -> None:
    if not store.get_engagement(engagement_id):
        raise HTTPException(404, f"Engagement '{store.clean(engagement_id)}' not found. Create or select one first.")


async def _persist_turn(engagement_id: str, user_text: str, assistant_text: str) -> None:
    """Best-effort persistence of a chat turn; a failed write must never break
    the chat reply itself."""
    try:
        store.append_chat_message(engagement_id, "user", user_text)
        store.append_chat_message(engagement_id, "assistant", assistant_text)
    except Exception:
        pass


def _enrich_with_cve(message: str) -> str:
    """Detect all CVE IDs in message and append verified metadata from local dataset."""
    cve_ids = list(dict.fromkeys(m.upper() for m in re.findall(r"CVE-\d{4}-\d+", message, re.IGNORECASE)))
    if not cve_ids:
        return message

    blocks = []
    for cve_id in cve_ids:
        cve_info = lookup_cve(cve_id)
        if cve_info:
            blocks.append(
                f"CVE: {cve_id}\n"
                f"Severity: {cve_info.get('severity')}\n"
                f"Vendor: {cve_info.get('vendor')}\n"
                f"Description: {cve_info.get('description')}\n"
                f"Recommendation: {cve_info.get('recommendation')}"
            )
    if not blocks:
        return message

    return message + "\n\nVerified CVE Information:\n\n" + "\n\n".join(blocks)


async def _handle_command_shortcut(req: ChatRequest) -> Optional[str]:
    """Handle SOC Executive Brief and existing formal report intents."""
    if soc_brief.is_soc_brief_request(req.message):
        focus_note = soc_brief.extract_focus_note(req.message)
        brief_res = await soc_brief.generate_soc_brief(
            req.engagement_id,
            history_fallback=req.history,
            focus_note=focus_note,
        )
        reply = brief_res["reply"]
        if not brief_res.get("empty"):
            await _persist_turn(req.engagement_id, req.message, reply)
        return reply

    fmt = ri.detect_report_request(req.message)
    if fmt:
        if ri.is_stub_backend():
            reply = ri.chat_stub_gate_reply()
            await _persist_turn(req.engagement_id, req.message, reply)
            return reply
        result = await generate_report_result(req.engagement_id, fmt, req.message)
        if "error" in result:
            raise HTTPException(result.get("status", 400), result["error"])
        reply = ri.format_report_reply(result, ri.is_stub_backend())
        await _persist_turn(req.engagement_id, req.message, reply)
        return reply

    return None


async def run_structured_turn(engagement_id: str, message: str, history, intent: str, role: Optional[str] = None) -> str:
    if role is not None and role not in ROLE_PRESETS:
        role = None
    messages = rag.build_chat_messages(engagement_id, message, history, role=role)
    messages[-1]["content"] += "\n\n" + FORMAT_INSTRUCTIONS[intent]
    reply = await chat(messages)

    valid = reply_has_valid_diagram(reply) if intent == "diagram" else is_valid_gfm_table(reply)
    if not valid:
        repair_history = history[-12:] + [{"role": "assistant", "content": reply}]
        messages = rag.build_chat_messages(engagement_id, REPAIR_INSTRUCTIONS[intent], repair_history, role=role)
        messages[-1]["content"] += "\n\nOriginal request: " + message
        reply = await chat(messages)

    return reply


@router.post("")
async def chat_endpoint(req: ChatRequest):
    _require_engagement(req.engagement_id)
    req.message = store.clean(req.message)
    if req.history:
        for entry in req.history:
            entry["content"] = store.clean(entry.get("content", ""))

    shortcut_reply = await _handle_command_shortcut(req)
    if shortcut_reply is not None:
        return {"reply": shortcut_reply}

    role = req.role if req.role in ROLE_PRESETS else None
    retrieval_query = await condense_query(req.history, req.message, settings.rag_level)
    req.message = _enrich_with_cve(req.message)

    intent = detect_structured_output_request(req.message)
    if intent:
        reply = await run_structured_turn(req.engagement_id, req.message, req.history or [], intent, role)
        await _persist_turn(req.engagement_id, req.message, reply)
        return {"reply": reply}

    messages = rag.build_chat_messages(req.engagement_id, req.message, req.history, role=role, retrieval_query=retrieval_query)
    reply = await chat(messages)
    await _persist_turn(req.engagement_id, req.message, reply)
    return {"reply": reply}


@router.post("/stream")
async def chat_stream_endpoint(req: ChatRequest):
    _require_engagement(req.engagement_id)
    req.message = store.clean(req.message)
    if req.history:
        for entry in req.history:
            entry["content"] = store.clean(entry.get("content", ""))

    shortcut_reply = await _handle_command_shortcut(req)
    if shortcut_reply is not None:
        async def shortcut_generator():
            yield shortcut_reply
        return StreamingResponse(shortcut_generator(), media_type="text/plain")

    role = req.role if req.role in ROLE_PRESETS else None
    retrieval_query = await condense_query(req.history, req.message, settings.rag_level)
    req.message = _enrich_with_cve(req.message)

    intent = detect_structured_output_request(req.message)
    if intent:
        reply = await run_structured_turn(req.engagement_id, req.message, req.history or [], intent, role)
        await _persist_turn(req.engagement_id, req.message, reply)
        async def generator():
            yield reply
        return StreamingResponse(generator(), media_type="text/plain")

    messages = rag.build_chat_messages(req.engagement_id, req.message, req.history, role=role, retrieval_query=retrieval_query)

    async def generator():
        acc = []
        async for token in chat_stream(messages):
            acc.append(token)
            yield token
        await _persist_turn(req.engagement_id, req.message, "".join(acc))

    return StreamingResponse(generator(), media_type="text/plain")


@router.get("/brief/view/{filename}")
async def view_soc_brief(filename: str):
    """Serve generated HTML SOC Executive Brief inline in browser for review/demo."""
    if ".." in filename or "/" in filename or "\\" in filename or not filename.endswith(".html"):
        raise HTTPException(400, "Invalid brief filename")
    path = os.path.join(settings.report_dir, filename)
    if not os.path.isfile(path):
        raise HTTPException(404, "SOC brief not found. Run /brief in chat first.")
    return FileResponse(path, media_type="text/html", filename=filename)


@router.get("/history/{engagement_id}")
async def chat_history(engagement_id: str, limit: int = 500):
    _require_engagement(engagement_id)
    try:
        turns = store.get_chat_history(engagement_id, limit=limit)
    except (KeyError, ValueError):
        raise HTTPException(404, f"Engagement '{store.clean(engagement_id)}' not found.")
    return {"engagement_id": store.clean(engagement_id), "turns": turns}


@router.delete("/history/{engagement_id}")
async def chat_history_clear(engagement_id: str, confirm: bool = False):
    _require_engagement(engagement_id)
    if not confirm:
        raise HTTPException(400, "Pass confirm=true to delete chat history for this engagement.")
    removed = store.clear_chat_history(engagement_id)
    return {"engagement_id": store.clean(engagement_id), "removed": removed}