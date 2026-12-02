import asyncio
import contextvars
import os
import datetime
import hmac
import json
import ssl as ssl_mod
import time
from pathlib import Path

from aiohttp import ClientSession, ClientTimeout, TCPConnector, web
from aiohttp_socks import ProxyConnector
from yarl import URL

CONFIG_PATH = Path("/opt/llm-gw/config.json")
CERT_PATH = Path("/opt/llm-gw/upstream.pem")
cfg = json.loads(CONFIG_PATH.read_text())

ssl_ctx = None
public_ssl_ctx = None


def rebuild_ssl_ctx():
    global ssl_ctx, public_ssl_ctx
    try:
        pem = CERT_PATH.read_text()
        ctx = ssl_mod.create_default_context(cadata=pem)
        ctx.check_hostname = False
        ssl_ctx = ctx
    except Exception:
        ssl_ctx = None
    public_ssl_ctx = ssl_mod.create_default_context()


def fetch_upstream_cert():
    host = URL(cfg["upstream"]).host
    port = URL(cfg["upstream"]).port or 443
    pem = ssl_mod.get_server_certificate((host, port))
    if "BEGIN CERTIFICATE" in pem:
        CERT_PATH.write_text(pem)
        return True
    return False


DIRECT = "direct"


class Egress:
    __slots__ = ("name", "inflight", "ok", "fail", "cooldown_until", "last_used")

    def __init__(self, name):
        self.name = name
        self.inflight = 0
        self.ok = 0
        self.fail = 0
        self.cooldown_until = 0.0
        self.last_used = 0.0

    @property
    def available(self):
        return self.inflight == 0 and time.monotonic() >= self.cooldown_until


class Pool:
    def __init__(self, names):
        self.egresses = {n: Egress(n) for n in names}
        self.cond = asyncio.Condition()

    def reload(self, names):
        for n in names:
            if n not in self.egresses:
                self.egresses[n] = Egress(n)
        self.egresses = {n: self.egresses[n] for n in names}

    async def acquire(self, timeout, fallback_direct=True):
        deadline = time.monotonic() + timeout
        async with self.cond:
            while True:
                free = [e for e in self.egresses.values() if e.available]
                if free:
                    e = min(free, key=lambda e: e.last_used)
                    e.inflight = 1
                    e.last_used = time.monotonic()
                    return e
                d = self.egresses.get(DIRECT)
                if fallback_direct and d is not None and d.inflight == 0:
                    d.inflight = 1
                    d.last_used = time.monotonic()
                    return d
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                try:
                    await asyncio.wait_for(self.cond.wait(), remaining)
                except asyncio.TimeoutError:
                    return None

    async def release(self, e, success=None, cooldown_s=0.0):
        async with self.cond:
            e.inflight = 0
            if success is True:
                e.ok += 1
                e.fail = 0
                e.cooldown_until = 0.0
            elif success is False:
                e.fail += 1
                if e.name == DIRECT:
                    e.cooldown_until = 0.0
                else:
                    e.cooldown_until = time.monotonic() + min(60, 30 * e.fail)
            elif cooldown_s > 0 and e.name != DIRECT:
                e.cooldown_until = time.monotonic() + cooldown_s
            self.cond.notify_all()


pool = Pool(cfg["egresses"])

log_lock = asyncio.Lock()
log_dir = Path(cfg["log_dir"])
log_dropped = 0
request_meta = contextvars.ContextVar("request_meta", default={})

primary_fail_streak = 0
primary_down_until = 0.0

provider_health = {}


def provider_available(name):
    state = provider_health.get(name)
    if not state:
        return True
    return time.time() >= state["cooldown_until"]


def mark_provider_result(name, status, outcome):
    now = time.time()
    state = provider_health.setdefault(name, {"fail": 0, "cooldown_until": 0.0})
    if outcome == "ok":
        state["fail"] = 0
        state["cooldown_until"] = 0.0
        return
    state["fail"] += 1
    if status == 429:
        cooldown = min(60, 30 * state["fail"])
    elif status in (401, 403):
        cooldown = min(120, 60 * state["fail"])
    elif status is not None and 400 <= status < 500:
        cooldown = 20
    else:
        cooldown = min(60, 30 * state["fail"])
    state["cooldown_until"] = now + cooldown


def primary_healthy():
    return time.time() >= primary_down_until


def mark_primary_success():
    global primary_fail_streak, primary_down_until
    primary_fail_streak = 0
    primary_down_until = 0.0


def mark_primary_failure():
    global primary_fail_streak, primary_down_until
    primary_fail_streak += 1
    or_cfg = cfg.get("openrouter") or {}
    if primary_fail_streak >= or_cfg.get("primary_fail_threshold", 2):
        primary_down_until = time.time() + or_cfg.get("primary_down_cooldown", 300)


def get_request_meta(request):
    peer = request.remote or ""
    forwarded = request.headers.get("X-Forwarded-For", "")
    return {
        "client_ip": (forwarded.split(",", 1)[0].strip() if forwarded else peer),
        "peer_ip": peer,
        "forwarded_for": forwarded,
        "user_agent": request.headers.get("User-Agent", ""),
        "host": request.headers.get("Host", ""),
        "content_type": request.headers.get("Content-Type", ""),
        "content_length": request.headers.get("Content-Length", ""),
    }


async def append_log(record):
    global log_dropped
    try:
        record.update(request_meta.get())
        line = json.dumps(record, ensure_ascii=False) + "\n"
        encoded = line.encode("utf-8")
        async with log_lock:
            now = datetime.datetime.now()
            day = now.date().isoformat()
            f = log_dir / f"gw-{day}.jsonl"
            max_log_bytes = int(cfg.get("log_max_total_bytes", 1024 * 1024 * 1024))
            max_log_bytes = max(1, max_log_bytes)

            files = sorted(
                (p for p in log_dir.glob("gw-*.jsonl") if p.is_file()),
                key=lambda p: p.stat().st_mtime,
            )

            # Rotate the named current file once it reaches the total cap.
            if f.exists() and f.stat().st_size >= max_log_bytes:
                rotated = log_dir / f"gw-{day}-{now.strftime('%H%M%S')}-{os.getpid()}.jsonl"
                if rotated == f:
                    rotated = log_dir / f"gw-{day}-{now.strftime('%H%M%S')}-{os.getpid()}-1.jsonl"
                f.rename(rotated)
                files = sorted(
                    (p for p in log_dir.glob("gw-*.jsonl") if p.is_file()),
                    key=lambda p: p.stat().st_mtime,
                )

            total = sum(p.stat().st_size for p in files)
            if f.exists() and f not in files:
                total += f.stat().st_size

            # Account for current and all old files, deleting oldest first.
            while total + len(encoded) > max_log_bytes:
                candidates = sorted(
                    (p for p in log_dir.glob("gw-*.jsonl") if p.is_file()),
                    key=lambda p: p.stat().st_mtime,
                )
                if not candidates:
                    break
                if len(candidates) == 1:
                    oldest = candidates[0]
                    if oldest == f:
                        oldest.unlink(missing_ok=True)
                        break
                    oldest.unlink(missing_ok=True)
                    break
                oldest = candidates[0]
                oldest.unlink(missing_ok=True)
                candidates = sorted(
                    (p for p in log_dir.glob("gw-*.jsonl") if p.is_file()),
                    key=lambda p: p.stat().st_mtime,
                )
                total = sum(p.stat().st_size for p in candidates)

            with open(f, "a", encoding="utf-8") as fh:
                if f.stat().st_size + len(encoded) <= max_log_bytes:
                    fh.write(line)
    except Exception:
        log_dropped += 1


def connector_for(egress_name):
    if egress_name.startswith("socks5://"):
        return ProxyConnector.from_url(egress_name, ssl=ssl_ctx)
    return TCPConnector(ssl=ssl_ctx)


def clean_content_type(content_type):
    if not content_type:
        return "application/json"
    return content_type.split(";", 1)[0].strip() or "application/json"


def build_session_and_kwargs(egress_name, ssl_obj=None):
    if ssl_obj is None:
        ssl_obj = ssl_ctx
    timeout = ClientTimeout(total=300, connect=20, sock_read=150)
    if egress_name == DIRECT:
        return ClientSession(connector=TCPConnector(ssl=ssl_obj), timeout=timeout), {}
    if egress_name.startswith("socks5://"):
        return ClientSession(connector=ProxyConnector.from_url(egress_name, ssl=ssl_obj), timeout=timeout), {}
    return ClientSession(connector=TCPConnector(ssl=ssl_obj), timeout=timeout), {"proxy": egress_name}


async def do_attempt(egress, method, url, body, headers, ssl_obj=None):
    session, kwargs = build_session_and_kwargs(egress.name, ssl_obj)
    try:
        async with session.request(method, url, data=body, headers=headers, **kwargs) as resp:
            data = await resp.read()
            return resp.status, data, resp.headers.get("Content-Type", "application/json")
    finally:
        await session.close()


async def relay_via_pool(method, path, body, headers, max_attempts, ssl_obj=None):
    """Attempt loop over the egress pool.

    Returns (status, data, ctype, egress_name, outcome)
    outcome: 'ok' | 'rate' | 'hardfail'
    """
    url = path
    hard_fails = 0
    upstream_5xx = 0
    rate_limited = 0
    last_data = b""
    last_ctype = None
    last_status = None
    for attempt in range(1, max_attempts + 1):
        egress = await pool.acquire(cfg["wait_free_timeout"])
        if egress is None:
            break
        egress_name = egress.name
        try:
            status, data, ctype = await do_attempt(egress, method, url, body, headers, ssl_obj)
        except Exception:
            await pool.release(egress, False)
            hard_fails += 1
            continue
        if status == 429:
            await pool.release(egress, None, cooldown_s=30)
            rate_limited += 1
            last_status, last_data, last_ctype = status, data, ctype
            continue
        if status in (401, 403):
            await pool.release(egress, None, cooldown_s=60)
            hard_fails += 1
            last_status, last_data, last_ctype = status, data, ctype
            continue
        if status >= 500:
            await pool.release(egress, None)
            upstream_5xx += 1
            last_status, last_data, last_ctype = status, data, ctype
            continue
        await pool.release(egress, True)
        return status, data, ctype, egress_name, "ok"
    if upstream_5xx > 0 or (hard_fails > 0 and not rate_limited):
        return (last_status or 502), last_data, last_ctype, None, "hardfail"
    return None, b"", None, None, "rate"


def check_auth(request):
    got = request.headers.get("Authorization", "")
    key = cfg.get("gateway_key") or ""
    candidates = [got, request.headers.get("api-key", ""), request.headers.get("x-api-key", "")]
    if not key:
        return False
    return any(hmac.compare_digest(candidate, f"Bearer {key}") or
               hmac.compare_digest(candidate, key) for candidate in candidates)


def build_upstream_url(path_qs):
    if ".." in path_qs or "%2e%2e" in path_qs.lower():
        return None
    base = URL(cfg["upstream"].rstrip("/"))
    u = base.join(URL(path_qs))
    if not u.path.startswith("/v1/"):
        return None
    return str(u)


def anthropic_to_openai(body):
    msgs = []
    sys = body.get("system")
    if sys:
        if isinstance(sys, list):
            sys = "\n".join(b.get("text", "") for b in sys if isinstance(b, dict))
        msgs.append({"role": "system", "content": sys})
    for m in body.get("messages", []):
        content = m.get("content", "")
        if isinstance(content, list):
            parts = []
            for b in content:
                if isinstance(b, dict) and b.get("type") == "text":
                    parts.append(b.get("text", ""))
                elif isinstance(b, str):
                    parts.append(b)
            content = "\n".join(parts)
        role = m.get("role")
        msgs.append({"role": role if role in ("user", "assistant") else "user", "content": content})
    out = {"model": body.get("model", ""), "messages": msgs}
    if body.get("max_tokens"):
        out["max_tokens"] = body["max_tokens"]
    if body.get("temperature") is not None:
        out["temperature"] = body["temperature"]
    if body.get("top_p") is not None:
        out["top_p"] = body["top_p"]
    return out


def openai_to_anthropic(resp, model):
    choice = (resp.get("choices") or [{}])[0]
    msg = choice.get("message") or {}
    text = msg.get("content") or ""
    reasoning = msg.get("reasoning_content") or ""
    finish = choice.get("finish_reason", "stop")
    stop_map = {"stop": "end_turn", "length": "max_tokens", "tool_calls": "tool_use"}
    usage = resp.get("usage") or {}
    content = []
    if reasoning:
        content.append({"type": "thinking", "thinking": reasoning, "signature": ""})
    if text or not content:
        content.append({"type": "text", "text": text})
    return {
        "id": resp.get("id", "msg_gw"),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_map.get(finish, "end_turn"),
        "stop_sequence": None,
        "usage": {
            "input_tokens": usage.get("prompt_tokens", 0),
            "output_tokens": usage.get("completion_tokens", 0),
        },
    }


def or_map_model(model):
    or_cfg = cfg.get("openrouter") or {}
    return (or_cfg.get("model_map") or {}).get(model, or_cfg.get("default_model", ""))


# Approximate context windows (in characters of input) per model. Models that
# are not listed get a conservative default so huge requests are not routed to
# them blindly.
MODEL_CONTEXT_WINDOWS = {
    "qiniu/conatus-free": 1000000,
    "openrouter/free": 1000000,
    "openrouter/auto": 128000,
    "inclusionai/ling-3.2-flash:free": 128000,
}
DEFAULT_MODEL_CONTEXT_WINDOW = 32768


def model_context_window(model):
    override = cfg.get("model_context_windows") or {}
    if isinstance(override, dict) and override.get(model):
        try:
            return int(override[model])
        except (TypeError, ValueError):
            pass
    return MODEL_CONTEXT_WINDOWS.get(model, DEFAULT_MODEL_CONTEXT_WINDOW)


def estimate_input_length(body):
    """Estimate the input length (characters) of a Chat Completions style body."""
    if not isinstance(body, dict):
        return 0
    total = 0
    msgs = body.get("messages")
    if isinstance(msgs, list):
        for m in msgs:
            if not isinstance(m, dict):
                continue
            content = m.get("content")
            if isinstance(content, str):
                total += len(content)
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, str):
                        total += len(part)
                    elif isinstance(part, dict) and isinstance(part.get("text"), str):
                        total += len(part["text"])
    for key in ("input", "instructions", "prompt"):
        value = body.get(key)
        if isinstance(value, str):
            total += len(value)
    return total


def provider_model_for(provider_name, orig_model):
    if provider_name == "nvidia-nim":
        return (cfg.get("nvidia_nim") or {}).get("model", "")
    if provider_name == "cloudflare-ai":
        return (cfg.get("cloudflare_ai") or {}).get("model", "")
    if provider_name == "openrouter-free":
        return "openrouter/free"
    return or_map_model(orig_model)


async def direct_request(method, url, body, headers):
    last_exc = None
    for _ in range(2):
        session, kwargs = build_session_and_kwargs(DIRECT, ssl_obj=public_ssl_ctx)
        try:
            async with session.request(method, url, data=body, headers=headers, **kwargs) as resp:
                data = await resp.read()
                return resp.status, data, resp.headers.get("Content-Type", "application/json")
        except Exception as exc:
            last_exc = exc
            await asyncio.sleep(2)
        finally:
            await session.close()
    raise last_exc if last_exc else RuntimeError("direct request failed")


class FallbackRequestError(ValueError):
    pass


def responses_to_chat(r):
    if not isinstance(r,dict): raise FallbackRequestError("Responses request must be a JSON object")
    blocked=("previous_response_id","conversation","background","prompt","max_tool_calls","truncation")
    bad=[k for k in blocked if r.get(k) not in (None,False,[],{})]
    if bad: raise FallbackRequestError("Responses fallback does not support: "+", ".join(bad))
    r.pop("include", None)
    r.pop("reasoning", None)
    allowed={"model","input","instructions","max_output_tokens","temperature","top_p","tools","tool_choice","stream","parallel_tool_calls","text","presence_penalty","frequency_penalty","seed","stop","user","store","metadata","service_tier","prompt_cache_key","safety_identifier"}
    unknown=sorted(set(r)-allowed-set(blocked))
    if unknown: raise FallbackRequestError("Responses fallback does not support request fields: "+", ".join(unknown))
    if r.get("store") is True: raise FallbackRequestError("Responses fallback does not support stored responses")
    msgs=[]
    if r.get("instructions") is not None:
        if not isinstance(r["instructions"],str): raise FallbackRequestError("Responses instructions must be a string")
        if r["instructions"]: msgs.append({"role":"system","content":r["instructions"]})
    inp=r.get("input","")
    if isinstance(inp,str):
        if inp: msgs.append({"role":"user","content":inp})
    elif isinstance(inp,list):
        for item in inp:
            if not isinstance(item,dict): raise FallbackRequestError("Responses input items must be objects")
            typ=item.get("type","message" if "role" in item else "")
            if typ=="message":
                role=item.get("role")
                if role not in ("system","developer","user","assistant"): raise FallbackRequestError(f"Responses message role '{role}' is unsupported")
                content=item.get("content","")
                if isinstance(content,list):
                    parts=[]
                    for p in content:
                        if not isinstance(p,dict) or p.get("type") not in ("input_text","text","output_text") or not isinstance(p.get("text"),str): raise FallbackRequestError("Responses non-text content is unsupported")
                        parts.append(p["text"])
                    content="".join(parts)
                if not isinstance(content,str): raise FallbackRequestError("Responses message content must be text")
                msgs.append({"role":"system" if role=="developer" else role,"content":content})
            elif typ=="function_call":
                cid,name,args=item.get("call_id"),item.get("name"),item.get("arguments","{}")
                if not isinstance(cid,str) or not isinstance(name,str) or not isinstance(args,str): raise FallbackRequestError("Invalid Responses function_call")
                msgs.append({"role":"assistant","tool_calls":[{"id":cid,"type":"function","function":{"name":name,"arguments":args}}]})
            elif typ=="function_call_output":
                cid,out=item.get("call_id"),item.get("output")
                if not isinstance(cid,str) or not isinstance(out,str): raise FallbackRequestError("Invalid Responses function_call_output")
                msgs.append({"role":"tool","tool_call_id":cid,"content":out})
            else: raise FallbackRequestError(f"Responses input item type '{typ or 'unknown'}' is unsupported")
    else: raise FallbackRequestError("Responses input must be a string or an array")
    if not msgs: raise FallbackRequestError("Responses fallback requires text input or instructions")
    out={"model":r.get("model",""),"messages":msgs}
    for k in ("temperature","top_p","stream","parallel_tool_calls","presence_penalty","frequency_penalty","seed","stop","user"):
        if k in r: out[k]=r[k]
    if "max_output_tokens" in r: out["max_tokens"]=r["max_output_tokens"]
    if "tools" in r:
        if not isinstance(r["tools"],list): raise FallbackRequestError("Responses tools must be an array")
        out["tools"]=[]
        for t in r["tools"]:
            if not isinstance(t,dict) or t.get("type")!="function":
                kind=t.get("type","unknown") if isinstance(t,dict) else "unknown"
                raise FallbackRequestError(f"Responses tool type '{kind}' is unsupported")
            if not isinstance(t.get("name"),str): raise FallbackRequestError("Responses function tool requires a name")
            out["tools"].append({"type":"function","function":{k:t[k] for k in ("name","description","parameters","strict") if k in t}})
    if "tool_choice" in r:
        c=r["tool_choice"]
        if isinstance(c,str) and c in ("auto","none","required"): out["tool_choice"]=c
        elif isinstance(c,dict) and c.get("type")=="function" and isinstance(c.get("name"),str): out["tool_choice"]={"type":"function","function":{"name":c["name"]}}
        else: raise FallbackRequestError("Responses tool_choice format is unsupported")
    if "text" in r:
        t=r["text"]
        if not isinstance(t,dict) or set(t)-{"format"}: raise FallbackRequestError("Responses text options other than format are unsupported")
        f=t.get("format")
        if f is not None:
            if isinstance(f,dict) and f.get("type")=="json_object": out["response_format"]={"type":"json_object"}
            elif isinstance(f,dict) and f.get("type")=="json_schema" and isinstance(f.get("name"),str) and "schema" in f: out["response_format"]={"type":"json_schema","json_schema":{k:f[k] for k in ("name","schema","strict") if k in f}}
            else: raise FallbackRequestError("Responses text format is unsupported")
    return out


def lenient_responses_to_chat(r):
    """Best-effort Chat Completions conversion for Responses requests that use
    unsupported fields. Drops what it cannot convert instead of raising, so the
    request can still be retried through fallback providers."""
    if not isinstance(r, dict):
        raise FallbackRequestError("Responses request must be a JSON object")
    r = {k: v for k, v in r.items() if k not in
         ("previous_response_id", "conversation", "background", "prompt",
          "max_tool_calls", "truncation", "include", "reasoning")}
    msgs = []
    instructions = r.get("instructions")
    if isinstance(instructions, str) and instructions:
        msgs.append({"role": "system", "content": instructions})
    inp = r.get("input", "")
    if isinstance(inp, str):
        if inp:
            msgs.append({"role": "user", "content": inp})
    elif isinstance(inp, list):
        for item in inp:
            if not isinstance(item, dict):
                continue
            role = item.get("role")
            typ = item.get("type", "message" if role else "")
            if typ == "message" and role in ("user", "assistant", "system"):
                content = item.get("content", "")
                if isinstance(content, str):
                    msgs.append({"role": role, "content": content})
                elif isinstance(content, list):
                    parts = [p.get("text") for p in content
                             if isinstance(p, dict) and isinstance(p.get("text"), str)]
                    if parts:
                        msgs.append({"role": role, "content": "\n".join(parts)})
            elif typ == "function_call":
                cid, name, args = item.get("call_id"), item.get("name"), item.get("arguments", "{}")
                if isinstance(cid, str) and isinstance(name, str) and isinstance(args, str):
                    msgs.append({"role": "assistant", "tool_calls": [
                        {"id": cid, "type": "function",
                         "function": {"name": name, "arguments": args}}]})
            elif typ == "function_call_output":
                cid, out = item.get("call_id"), item.get("output")
                if isinstance(cid, str) and isinstance(out, str):
                    msgs.append({"role": "tool", "tool_call_id": cid, "content": out})
    if not msgs:
        raise FallbackRequestError("Responses fallback requires text input or instructions")
    out = {"model": r.get("model", ""), "messages": msgs}
    for k in ("max_output_tokens", "temperature", "top_p", "stream",
              "parallel_tool_calls", "presence_penalty", "frequency_penalty",
              "seed", "stop", "user"):
        if k in r:
            out[k] = r[k]
    if "max_output_tokens" in r:
        out["max_tokens"] = r["max_output_tokens"]
    return out


def sse_json_events(data):
    for line in data.decode("utf-8","replace").splitlines():
        if line.startswith("data:"):
            value=line[5:].strip()
            if value and value!="[DONE]":
                try:
                    obj=json.loads(value)
                    if isinstance(obj,dict): yield obj
                except (TypeError,ValueError): pass


def _chunk_output(obj):
    if "error" in obj: return False
    for c in obj.get("choices",[]):
        d=c.get("delta") or c.get("message") or {}; text=d.get("content")
        if (isinstance(text,str) and text.strip()) or d.get("tool_calls") or d.get("function_call"): return True
    return False


def response_has_text(data, content_type="application/json", streaming=False):
    if streaming or "text/event-stream" in (content_type or "").lower():
        events=list(sse_json_events(data))
        return bool(events) and not any("error" in x for x in events) and any(_chunk_output(x) for x in events)
    try:
        o=json.loads(data)
        if not isinstance(o,dict): return False
        for c in o.get("choices",[]):
            m=c.get("message") or c.get("delta") or {}; text=m.get("content")
            if (isinstance(text,str) and text.strip()) or m.get("tool_calls") or m.get("function_call"): return True
        return any(isinstance(x,dict) and (x.get("text") or x.get("arguments") or x.get("type") in ("message","function_call","reasoning")) for x in o.get("output",[])) or bool(o.get("output_text"))
    except Exception: return False


def chat_to_responses(data):
    try: o=json.loads(data); c=o["choices"][0]; m=c.get("message") or {}
    except Exception: raise FallbackRequestError("fallback returned invalid chat-completions JSON")
    rid=str(o.get("id","gw")); output=[]; content=m.get("content")
    if isinstance(content,list):
        parts=[]
        for part in content:
            if isinstance(part,str): parts.append(part)
            elif isinstance(part,dict) and part.get("type") in ("text","output_text") and isinstance(part.get("text"),str): parts.append(part["text"])
            else: raise FallbackRequestError("fallback returned unsupported non-text content")
        content="".join(parts)
    if isinstance(content,str) and content: output.append({"type":"message","id":"msg_"+rid,"status":"completed","role":"assistant","content":[{"type":"output_text","text":content,"annotations":[]}]})
    for call in m.get("tool_calls") or []:
        if not isinstance(call,dict): raise FallbackRequestError("fallback returned malformed tool-call output")
        f=call.get("function") or {}; cid=call.get("id"); name=f.get("name"); args=f.get("arguments","")
        if not all(isinstance(x,str) for x in (cid,name,args)): raise FallbackRequestError("fallback returned malformed tool-call output")
        output.append({"type":"function_call","id":"fc_"+cid,"status":"completed","call_id":cid,"name":name,"arguments":args})
    if not output: raise FallbackRequestError("fallback returned no representable text or tool output")
    u=o.get("usage") or {}; a=u.get("prompt_tokens",0); b=u.get("completion_tokens",0); length=c.get("finish_reason")=="length"
    return {"id":"resp_"+rid,"object":"response","created_at":o.get("created",int(time.time())),"status":"incomplete" if length else "completed","error":None,"incomplete_details":{"reason":"max_output_tokens"} if length else None,"model":o.get("model",""),"output":output,"usage":{"input_tokens":a,"output_tokens":b,"total_tokens":u.get("total_tokens",a+b)}}


def chat_sse_to_responses(data):
    events=list(sse_json_events(data))
    if not events or any("error" in x for x in events): raise FallbackRequestError("fallback returned invalid or error-only stream")
    text=[]; calls={}; rid="gw"; created=int(time.time()); model=""; usage={}
    for e in events:
        rid=e.get("id",rid); created=e.get("created",created); model=e.get("model",model); usage=e.get("usage",usage)
        for c in e.get("choices",[]):
            if c.get("index",0)!=0: continue
            d=c.get("delta") or {}; x=d.get("content")
            if isinstance(x,str): text.append(x)
            elif isinstance(x,list): text.extend(part.get("text","") for part in x if isinstance(part,dict) and isinstance(part.get("text"),str))
            for call in d.get("tool_calls") or []:
                if not isinstance(call,dict): raise FallbackRequestError("fallback stream returned malformed tool-call output")
                t=calls.setdefault(call.get("index",0),{"id":"","name":"","arguments":""})
                if isinstance(call.get("id"),str): t["id"]=call["id"]
                f=call.get("function") or {}
                if isinstance(f.get("name"),str): t["name"]+=f["name"]
                if isinstance(f.get("arguments"),str): t["arguments"]+=f["arguments"]
    text="".join(text)
    if not text and not calls: raise FallbackRequestError("fallback stream contained no text or tool output")
    output=[]
    if text: output.append({"type":"message","id":"msg_"+str(rid),"status":"completed","role":"assistant","content":[{"type":"output_text","text":text,"annotations":[]}]})
    for i in sorted(calls):
        t=calls[i]
        if not t["id"] or not t["name"]: raise FallbackRequestError("fallback stream contained malformed tool output")
        output.append({"type":"function_call","id":"fc_"+t["id"],"status":"completed","call_id":t["id"],"name":t["name"],"arguments":t["arguments"]})
    a=usage.get("prompt_tokens",0); b=usage.get("completion_tokens",0); resp={"id":"resp_"+str(rid),"object":"response","created_at":created,"status":"completed","error":None,"incomplete_details":None,"model":model,"output":output,"usage":{"input_tokens":a,"output_tokens":b,"total_tokens":usage.get("total_tokens",a+b)}}
    frames=[]
    def emit(k,v): frames.append("event: "+k+chr(10)+"data: "+json.dumps(v,separators=(",",":"))+chr(10)+chr(10))
    emit("response.created",{"type":"response.created","response":{**resp,"status":"in_progress","output":[]}})
    emit("response.in_progress",{"type":"response.in_progress","response":{**resp,"status":"in_progress","output":[]}})
    for i,item in enumerate(output):
        if item["type"]=="message":
            p=item["content"][0]
            emit("response.output_item.added",{"type":"response.output_item.added","output_index":i,"item":{**item,"status":"in_progress","content":[]}})
            emit("response.content_part.added",{"type":"response.content_part.added","item_id":item["id"],"output_index":i,"content_index":0,"part":{"type":"output_text","text":"","annotations":[]}})
            emit("response.output_text.delta",{"type":"response.output_text.delta","item_id":item["id"],"output_index":i,"content_index":0,"delta":p["text"]})
            emit("response.output_text.done",{"type":"response.output_text.done","item_id":item["id"],"output_index":i,"content_index":0,"text":p["text"]})
            emit("response.content_part.done",{"type":"response.content_part.done","item_id":item["id"],"output_index":i,"content_index":0,"part":p})
            emit("response.output_item.done",{"type":"response.output_item.done","output_index":i,"item":item})
        else:
            emit("response.output_item.added",{"type":"response.output_item.added","output_index":i,"item":{**item,"status":"in_progress","arguments":""}})
            emit("response.function_call_arguments.delta",{"type":"response.function_call_arguments.delta","item_id":item["id"],"output_index":i,"delta":item["arguments"]})
            emit("response.function_call_arguments.done",{"type":"response.function_call_arguments.done","item_id":item["id"],"output_index":i,"arguments":item["arguments"]})
            emit("response.output_item.done",{"type":"response.output_item.done","output_index":i,"item":item})
    emit("response.completed",{"type":"response.completed","response":resp})
    return "".join(frames).encode()


async def openrouter_relay(openai_body, orig_model, model_override=None):
    or_cfg = cfg.get("openrouter") or {}
    body = dict(openai_body)
    body["model"] = model_override or or_map_model(orig_model)
    body.pop("reasoning_effort", None)
    payload = json.dumps(body).encode()
    headers = {
        "Authorization": f"Bearer {or_cfg.get('api_key')}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://llm-gw.local",
        "X-Title": "llm-gw",
    }
    url = or_cfg["base_url"].rstrip("/") + "/chat/completions"
    try:
        status, data, ctype = await direct_request("POST", url, payload, headers)
        if status >= 400 or not response_has_text(data, ctype, bool(body.get("stream"))):
            return status, data, ctype, DIRECT, "hardfail", payload
        return status, data, ctype, DIRECT, "ok", payload
    except Exception:
        return None, b"", None, DIRECT, "hardfail", payload


async def nim_relay(openai_body):
    nim_cfg = cfg.get("nvidia_nim") or {}
    body = dict(openai_body)
    body["model"] = nim_cfg.get("model", "nvidia/nemotron-3.5-lightning-30b-a3b")
    body.pop("reasoning_effort", None)
    body.setdefault("max_tokens", 400)
    payload = json.dumps(body).encode()
    headers = {
        "Authorization": f"Bearer {nim_cfg.get('api_key')}",
        "Content-Type": "application/json",
    }
    url = nim_cfg.get("base_url", "https://integrate.api.nvidia.com/v1").rstrip("/") + "/chat/completions"
    try:
        status, data, ctype = await direct_request("POST", url, payload, headers)
        if status >= 400 or not response_has_text(data, ctype, bool(body.get("stream"))):
            return status, data, ctype, DIRECT, "hardfail", payload
        return status, data, ctype, DIRECT, "ok", payload
    except Exception:
        return None, b"", None, DIRECT, "hardfail", payload


async def cloudflare_relay(openai_body):
    cf_cfg = cfg.get("cloudflare_ai") or {}
    body = dict(openai_body)
    body["model"] = cf_cfg.get("model", "@cf/meta/llama-3.3-70b-instruct-fp8-fast")
    body.pop("reasoning_effort", None)
    payload = json.dumps(body).encode()
    headers = {
        "Authorization": f"Bearer {cf_cfg.get('api_token')}",
        "Content-Type": "application/json",
    }
    url = f"{cf_cfg['base_url'].rstrip('/')}/accounts/{cf_cfg['account_id']}/ai/v1/chat/completions"
    try:
        status, data, ctype = await direct_request("POST", url, payload, headers)
        if status >= 400 or not response_has_text(data, ctype, bool(body.get("stream"))):
            return status, data, ctype, DIRECT, "hardfail", payload
        return status, data, ctype, DIRECT, "ok", payload
    except Exception:
        return None, b"", None, DIRECT, "hardfail", payload


async def stream_primary(request, body, url, headers, egress_count=None):
    """Pass an upstream SSE response through incrementally for /responses and /chat/completions."""
    t0 = time.monotonic()
    last_status = None
    last_data = b""
    last_ctype = "application/json"
    attempts = egress_count or cfg["max_attempts"]
    for attempt in range(1, attempts + 1):
        egress = await pool.acquire(cfg["wait_free_timeout"])
        if egress is None:
            break
        session, kwargs = build_session_and_kwargs(egress.name, ssl_obj=public_ssl_ctx)
        try:
            resp = await session.request(request.method, url, data=body, headers=headers, **kwargs)
            if resp.status == 429:
                last_status, last_data = resp.status, await resp.read()
                await pool.release(egress, None, cooldown_s=30)
                resp.release()
                continue
            if resp.status in (401, 403):
                last_status, last_data = resp.status, await resp.read()
                await pool.release(egress, None, cooldown_s=60)
                resp.release()
                continue
            if resp.status >= 500:
                last_status, last_data = resp.status, await resp.read()
                await pool.release(egress, None)
                resp.release()
                continue

            ctype = clean_content_type(resp.headers.get("Content-Type", "application/json"))
            out = web.StreamResponse(status=resp.status, headers={})
            out.headers["Content-Type"] = ctype
            if "Cache-Control" in resp.headers:
                out.headers["Cache-Control"] = resp.headers["Cache-Control"]
            if "X-Request-Id" in resp.headers:
                out.headers["X-Request-Id"] = resp.headers["X-Request-Id"]
            await out.prepare(request)
            mark_primary_success()
            await pool.release(egress, True)
            collected = bytearray()
            async for chunk in resp.content.iter_chunked(65536):
                if len(collected) < cfg["log_max_body_bytes"]:
                    remaining = cfg["log_max_body_bytes"] - len(collected)
                    collected.extend(chunk[:remaining])
                await out.write(chunk)
            await out.write_eof()
            await append_log({
                "ts": datetime.datetime.now().isoformat(timespec="milliseconds"),
                "upstream": "primary", "egress": egress.name,
                "method": request.method, "path": request.path_qs, "status": resp.status,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "request": body[:cfg["log_max_body_bytes"]].decode("utf-8", "replace"),
                "response": bytes(collected).decode("utf-8", "replace"),
            })
            return out
        except asyncio.CancelledError:
            await pool.release(egress, False)
            raise
        except Exception:
            await pool.release(egress, False)
            continue
        finally:
            await session.close()
    return web.Response(status=last_status or 502, body=last_data or b"", content_type=last_ctype)

async def handle_v1(request):
    request_meta.set(get_request_meta(request))
    if not check_auth(request):
        await append_log({
            "ts": datetime.datetime.now().isoformat(timespec="milliseconds"),
            "upstream": "gateway", "egress": "",
            "method": request.method, "path": request.path_qs,
            "status": 401, "latency_ms": 0,
            "request": "",
            "response": "unauthorized",
        })
        return web.json_response({"error": "unauthorized"}, status=401)
    body = await request.read()
    path_qs = request.path_qs
    method = request.method
    t0 = time.monotonic()
    or_cfg = cfg.get("openrouter") or {}
    or_enabled = or_cfg.get("enabled", False)
    is_anthropic = request.path == "/v1/messages"

    orig_model = ""
    openai_body = None
    if is_anthropic:
        try:
            anthropic_body = json.loads(body)
        except Exception:
            return web.json_response({"error": "invalid json"}, status=400)
        orig_model = anthropic_body.get("model", "")
        openai_body = anthropic_to_openai(anthropic_body)
        body = json.dumps(openai_body).encode()
        primary_path = "/v1/chat/completions"
    else:
        primary_path = path_qs
        if method == "POST":
            try:
                orig_model = (json.loads(body) or {}).get("model", "")
            except Exception:
                orig_model = ""

    use_primary = primary_healthy()
    if use_primary:
        url = build_upstream_url(primary_path)
        if url is None:
            return web.json_response({"error": "path not allowed"}, status=400)
        fwd_headers = {"Authorization": f"Bearer {cfg['upstream_api_key']}",
                       "Content-Type": request.headers.get("Content-Type", "application/json")}
        is_native_stream = (
            method == "POST" and
            not is_anthropic and
            (request.path in ("/v1/responses", "/v1/chat/completions")) and
            (isinstance(json.loads(body or b"{}"), dict) and json.loads(body or b"{}").get("stream") is True)
        )
        if is_native_stream:
            streamed = await stream_primary(request, body, url, fwd_headers)
            if getattr(streamed, "status", 200) not in (429, 401, 403, 502, 503):
                return streamed
            mark_primary_failure()
        status, data, ctype, egress_name, outcome = await relay_via_pool(
            method, url, body, fwd_headers, cfg["max_attempts"], ssl_obj=public_ssl_ctx)
        if outcome == "ok":
            mark_primary_success()
            if is_anthropic:
                try:
                    data = json.dumps(openai_to_anthropic(json.loads(data), orig_model)).encode()
                    ctype = "application/json"
                except Exception:
                    pass
            await append_log({
                "ts": datetime.datetime.now().isoformat(timespec="milliseconds"),
                "upstream": "primary", "egress": egress_name,
                "method": method, "path": path_qs, "status": status,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "request": body[: cfg["log_max_body_bytes"]].decode("utf-8", "replace"),
                "response": data[: cfg["log_max_body_bytes"]].decode("utf-8", "replace"),
            })
            return web.Response(status=status, body=data, content_type=clean_content_type(ctype))
        if outcome == "hardfail":
            mark_primary_failure()
        elif outcome == "rate":
            mark_primary_failure()
            await append_log({
                "ts": datetime.datetime.now().isoformat(timespec="milliseconds"),
                "upstream": "primary", "egress": "",
                "method": method, "path": path_qs, "status": 429,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "request": body[: cfg["log_max_body_bytes"]].decode("utf-8", "replace"),
                "response": "rate limited after attempts",
            })

    if not or_enabled:
        return web.json_response({"error": "primary unavailable and fallback disabled"}, status=502)

    if method == "POST":
        fallback_error = None
        try:
            original_input = json.loads(body) if body else {}
            openai_input = openai_body if is_anthropic else (responses_to_chat(original_input) if request.path == "/v1/responses" else original_input)
        except json.JSONDecodeError as exc:
            error_data = json.dumps({"error": {"message": "invalid JSON", "code": "invalid_json"}}).encode()
            await append_log({"ts": datetime.datetime.now().isoformat(timespec="milliseconds"), "upstream": "gateway", "egress": "", "method": method, "path": path_qs, "status": 400, "latency_ms": int((time.monotonic() - t0) * 1000), "request": body[: cfg["log_max_body_bytes"]].decode("utf-8", "replace"), "response": error_data.decode("utf-8", "replace"), "fallback_attempts": []})
            return web.Response(status=400, body=error_data, content_type="application/json")
        except FallbackRequestError as exc:
            # The Responses request uses fields the strict Chat Completions
            # conversion rejects. Do not return 422 right away: retry the
            # fallback providers using a lenient Chat Completions conversion
            # of the original request (drop unsupported fields, keep text and
            # tool input). If even the lenient conversion fails, fall through
            # to the 422 below.
            fallback_error = exc
            try:
                openai_input = lenient_responses_to_chat(original_input)
            except FallbackRequestError as exc2:
                openai_input = None
                fallback_error = exc2
        if openai_input is None and fallback_error is not None:
            message = str(fallback_error) if fallback_error else "unsupported request"
            error_data = json.dumps({"error": {"message": message, "code": "fallback_unsupported_request"}}).encode()
            await append_log({"ts": datetime.datetime.now().isoformat(timespec="milliseconds"), "upstream": "gateway", "egress": "", "method": method, "path": path_qs, "status": 422, "latency_ms": int((time.monotonic() - t0) * 1000), "request": body[: cfg["log_max_body_bytes"]].decode("utf-8", "replace"), "response": error_data.decode("utf-8", "replace"), "fallback_attempts": []})
            return web.Response(status=422, body=error_data, content_type="application/json")
        attempts = []

        provider_steps = (
            ("openrouter-ling", openrouter_relay, (openai_input, orig_model)),
            ("nvidia-nim", nim_relay, (openai_input,)),
            ("cloudflare-ai", cloudflare_relay, (openai_input,)),
            ("openrouter-free", openrouter_relay, (openai_input, orig_model, "openrouter/free")),
        )
        f_status = None
        f_data = b""
        f_ctype = "application/json"
        f_egress = ""
        f_payload = body
        f_outcome = "hardfail"
        upstream_tag = ""

        # Skip providers that are on cooldown or whose model context window
        # is too small for the estimated request input.
        input_length = estimate_input_length(openai_input)
        candidates = []
        skipped = {}
        context_blocked = 0
        for provider_name, relay, relay_args in provider_steps:
            if not provider_available(provider_name):
                skipped[provider_name] = {"provider": provider_name, "status": None, "outcome": "cooldown"}
                continue
            window = model_context_window(provider_model_for(provider_name, orig_model))
            if input_length > window:
                skipped[provider_name] = {"provider": provider_name, "status": None, "outcome": "context_length_exceeded"}
                context_blocked += 1
                continue
            candidates.append((provider_name, relay, relay_args))

        if not candidates and context_blocked > 0:
            error_data = json.dumps({"error": {"message": "request input exceeds the context window of all fallback models", "code": "context_length_exceeded"}}).encode()
            await append_log({"ts": datetime.datetime.now().isoformat(timespec="milliseconds"), "upstream": "gateway", "egress": "", "method": method, "path": path_qs, "status": 400, "latency_ms": int((time.monotonic() - t0) * 1000), "request": body[: cfg["log_max_body_bytes"]].decode("utf-8", "replace"), "response": error_data.decode("utf-8", "replace"), "fallback_attempts": attempts})
            return web.Response(status=400, body=error_data, content_type="application/json")

        async def _run_provider(relay, relay_args):
            try:
                return await relay(*relay_args)
            except Exception:
                return (None, b"", None, DIRECT, "hardfail", b"")

        processed = {}

        def consume_result(provider_name, result):
            nonlocal f_status, f_data, f_ctype, f_egress, f_payload, f_outcome, upstream_tag
            f_status, f_data, f_ctype, f_egress, f_outcome, f_payload = result
            provider_status = f_status
            if f_outcome == "ok" and request.path == "/v1/responses":
                try:
                    if openai_input.get("stream") is True:
                        f_data = chat_sse_to_responses(f_data)
                        f_ctype = "text/event-stream"
                    else:
                        f_data = json.dumps(chat_to_responses(f_data), ensure_ascii=False).encode("utf-8")
                        f_ctype = "application/json"
                except FallbackRequestError as exc:
                    f_outcome = "hardfail"
                    f_data = json.dumps({"error": {"message": str(exc), "code": "fallback_response_unsupported"}}).encode()
                    f_ctype = "application/json"
            processed[provider_name] = {
                "attempt": {"provider": provider_name, "status": provider_status, "outcome": f_outcome},
                "status": f_status, "data": f_data, "ctype": f_ctype,
                "egress": f_egress, "outcome": f_outcome, "payload": f_payload,
            }
            upstream_tag = provider_name
            mark_provider_result(provider_name, provider_status, f_outcome)
            return f_outcome == "ok"

        if candidates:
            tasks = {asyncio.create_task(_run_provider(relay, args)): name
                     for name, relay, args in candidates}
            pending = set(tasks)
            found_ok = False
            while pending and not found_ok:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    if found_ok:
                        break
                    provider_name = tasks[task]
                    if consume_result(provider_name, task.result()):
                        found_ok = True
                        break
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

        # Rebuild the attempt log in provider order, stopping at the first
        # successful result (matching the previous sequential behavior).
        for provider_name, relay, relay_args in provider_steps:
            entry = processed.get(provider_name)
            if entry is None:
                if provider_name in skipped:
                    attempts.append(skipped[provider_name])
                continue
            attempts.append(entry["attempt"])
            f_status = entry["status"]
            f_data = entry["data"]
            f_ctype = entry["ctype"]
            f_egress = entry["egress"]
            f_outcome = entry["outcome"]
            f_payload = entry["payload"]
            upstream_tag = provider_name
            if f_outcome == "ok":
                break

        if f_outcome == "ok" and is_anthropic:
            try:
                f_data = json.dumps(openai_to_anthropic(json.loads(f_data), orig_model)).encode()
                f_ctype = "application/json"
            except Exception:
                pass
        resp_status = f_status if f_outcome == "ok" else (429 if f_outcome == "rate" else 502)
        await append_log({
            "ts": datetime.datetime.now().isoformat(timespec="milliseconds"),
            "upstream": upstream_tag, "egress": f_egress or "",
            "fallback_attempts": attempts,
            "method": method, "path": path_qs, "status": resp_status,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "request": f_payload[: cfg["log_max_body_bytes"]].decode("utf-8", "replace"),
            "response": f_data[: cfg["log_max_body_bytes"]].decode("utf-8", "replace"),
        })
        return web.Response(status=resp_status, body=f_data,
                            content_type=clean_content_type(f_ctype))

    or_url = (or_cfg.get("base_url") or "").rstrip("/") + "/models"
    or_headers = {"Authorization": f"Bearer {or_cfg.get('api_key')}"}
    try:
        status, data, ctype = await direct_request("GET", or_url, b"", or_headers)
        outcome = "ok"
    except Exception:
        status, data, ctype, outcome = None, b"", None, "hardfail"
    await append_log({
        "ts": datetime.datetime.now().isoformat(timespec="milliseconds"),
        "upstream": "openrouter", "egress": DIRECT,
        "method": method, "path": path_qs, "status": status or 502,
        "latency_ms": int((time.monotonic() - t0) * 1000),
        "request": "", "response": data.decode("utf-8", "replace")[: cfg["log_max_body_bytes"]],
    })
    if outcome == "ok":
        return web.Response(status=status, body=data, content_type=ctype or "application/json")
    return web.json_response({"error": "primary unavailable"}, status=502)


async def handle_admin_status(request):
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    stats = []
    for e in pool.egresses.values():
        stats.append({"egress": e.name, "inflight": e.inflight, "ok": e.ok,
                      "fail": e.fail, "cooldown_s": max(0, int(e.cooldown_until - time.monotonic()))})
    available = sum(1 for e in pool.egresses.values() if e.available)
    return web.json_response({
        "total": len(pool.egresses), "available": available,
        "log_dropped": log_dropped,
        "primary_fail_streak": primary_fail_streak,
        "primary_down": not primary_healthy(),
        "egresses": stats,
    })


async def handle_admin_reload(request):
    global cfg
    if not check_auth(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    cfg = json.loads(CONFIG_PATH.read_text())
    async with pool.cond:
        pool.reload(cfg["egresses"])
        pool.cond.notify_all()
    return web.json_response({"ok": True, "total": len(pool.egresses)})


async def periodic_notify():
    while True:
        await asyncio.sleep(5)
        async with pool.cond:
            pool.cond.notify_all()


async def refresh_cert_loop():
    while True:
        await asyncio.sleep(3600)
        try:
            await asyncio.to_thread(fetch_upstream_cert)
            rebuild_ssl_ctx()
        except Exception:
            pass


async def health_prober():
    # Probe failed egresses infrequently (default 600s, configurable via
    # config.json "health_probe_interval") instead of every 60s, so health
    # checks do not burn upstream API quota.
    interval = int(cfg.get("health_probe_interval", 600))
    while True:
        await asyncio.sleep(interval)
        try:
            candidates = [e for e in pool.egresses.values()
                          if e.name != DIRECT and e.inflight == 0 and e.fail > 0][:8]
            if not candidates:
                continue
            probe_url = cfg["upstream"].rstrip("/") + "/v1/models"
            headers = {"Authorization": f"Bearer {cfg['upstream_api_key']}"}
            for e in candidates:
                async with pool.cond:
                    if e.inflight != 0:
                        continue
                    e.inflight = 1
                try:
                    session, kwargs = build_session_and_kwargs(e.name)
                    try:
                        async with session.get(probe_url, headers=headers, **kwargs) as resp:
                            await resp.read()
                            ok = resp.status == 200
                    finally:
                        await session.close()
                    await pool.release(e, True if ok else False)
                except Exception:
                    await pool.release(e, False)
        except Exception:
            pass


def make_app():
    app = web.Application(client_max_size=8 * 1024 * 1024)
    app.router.add_route("GET", "/admin/status", handle_admin_status)
    app.router.add_route("POST", "/admin/reload", handle_admin_reload)
    app.router.add_route("*", "/v1/{tail:.*}", handle_v1)
    return app


async def app_startup(app):
    rebuild_ssl_ctx()
    app["notify_task"] = asyncio.create_task(periodic_notify())
    app["cert_task"] = asyncio.create_task(refresh_cert_loop())
    app["health_task"] = asyncio.create_task(health_prober())


if __name__ == "__main__":
    listen = cfg["listen"]
    host, port = listen.rsplit(":", 1)
    app = make_app()
    app.on_startup.append(app_startup)
    web.run_app(app, host=host, port=int(port))
