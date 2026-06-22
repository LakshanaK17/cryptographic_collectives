
import streamlit as st
from pathlib import Path
from datetime import datetime, timezone, timedelta
import hashlib
import html as html_lib
import io
import json
import secrets
import shutil
import uuid
import qrcode
from cryptography.fernet import Fernet, InvalidToken
from content_classifier import scan_content

APP_NAME = "SecureDoc Chain"
DEMO_OWNER = "Cryptographiccollective"
DEMO_RECIPIENT = "Team4"
DATA_DIR = Path("data")
FILES_DIR = DATA_DIR / "encrypted_files"
LEDGER_FILE = DATA_DIR / "ledger.json"
DOCS_FILE = DATA_DIR / "documents.json"
MASTER_KEY_FILE = DATA_DIR / "master.key"

for folder in (DATA_DIR, FILES_DIR):
    folder.mkdir(parents=True, exist_ok=True)

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def canonical_json(data) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))

def load_json(path: Path, default):
    if not path.exists():
        path.write_text(json.dumps(default, indent=2), encoding="utf-8")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return default

def save_json(path: Path, data):
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")

def get_master_fernet():
    if not MASTER_KEY_FILE.exists():
        MASTER_KEY_FILE.write_bytes(Fernet.generate_key())
    return Fernet(MASTER_KEY_FILE.read_bytes())

def add_block(event_type: str, actor: str, document_id: str | None, payload: dict):
    ledger = load_json(LEDGER_FILE, [])
    previous_hash = ledger[-1]["block_hash"] if ledger else "0" * 64
    block = {
        "index": len(ledger),
        "timestamp": now_iso(),
        "event_type": event_type,
        "actor": actor,
        "document_id": document_id,
        "payload": payload,
        "previous_hash": previous_hash,
        "nonce": secrets.token_hex(4),
    }
    block["block_hash"] = sha256_bytes(canonical_json(block).encode())
    ledger.append(block)
    save_json(LEDGER_FILE, ledger)
    return block

def verify_chain():
    ledger = load_json(LEDGER_FILE, [])
    issues = []
    for i, block in enumerate(ledger):
        stored_hash = block.get("block_hash")
        clone = dict(block)
        clone.pop("block_hash", None)
        recalculated = sha256_bytes(canonical_json(clone).encode())
        expected_previous = "0" * 64 if i == 0 else ledger[i - 1]["block_hash"]
        if stored_hash != recalculated:
            issues.append(f"Block {i}: block hash mismatch")
        if block.get("previous_hash") != expected_previous:
            issues.append(f"Block {i}: previous-hash link broken")
    return len(issues) == 0, issues

def get_documents():
    return load_json(DOCS_FILE, [])

def save_documents(docs):
    save_json(DOCS_FILE, docs)

def find_doc(doc_id):
    for doc in get_documents():
        if doc["document_id"] == doc_id:
            return doc
    return None

def parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    return datetime.fromisoformat(ts)

def user_access_valid(doc: dict, user: str) -> tuple[bool, str | None]:
    if user not in doc.get("allowed_users", []):
        return False, "Not on access list"
    if user in doc.get("revoked_users", []):
        return False, "Access revoked"
    grant = doc.get("user_grants", {}).get(user)
    if grant and grant.get("expires_at"):
        expires = parse_iso(grant["expires_at"])
        if expires and datetime.now(timezone.utc) > expires:
            return False, f"Access expired at {grant['expires_at']}"
    return True, None

def grant_expiry_label(doc: dict, user: str) -> str:
    grant = doc.get("user_grants", {}).get(user)
    if not grant or not grant.get("expires_at"):
        return "no expiry"
    expires = parse_iso(grant["expires_at"])
    if expires and datetime.now(timezone.utc) > expires:
        return f"expired {grant['expires_at']}"
    return f"until {grant['expires_at']}"

def build_trust_certificate(doc: dict, actor: str, block: dict, chain_ok: bool) -> dict:
    return {
        "certificate_type": "SecureDoc Chain Access Receipt",
        "issued_at": now_iso(),
        "document_id": doc["document_id"],
        "document_name": doc["original_name"],
        "classification": doc["classification"],
        "owner": doc["owner"],
        "plaintext_fingerprint_sha256": doc["plaintext_hash"],
        "accessed_by": actor,
        "ledger_block_index": block["index"],
        "ledger_block_hash": block["block_hash"],
        "ledger_chain_valid": chain_ok,
        "issuer": APP_NAME,
        "verification_note": "Third parties can confirm this receipt against the exported audit ledger.",
    }

def qr_payload(doc: dict) -> str:
    return f"SECUREDOC|{doc['document_id']}|{doc['plaintext_hash']}"

def make_qr_image(payload: str) -> bytes:
    img = qrcode.make(payload)
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    return buffer.getvalue()

def document_custody_events(doc_id: str) -> list[dict]:
    ledger = load_json(LEDGER_FILE, [])
    return [b for b in ledger if b.get("document_id") == doc_id]

EVENT_ICONS = {
    "DOCUMENT_REGISTERED": "📄",
    "ACCESS_GRANTED": "✅",
    "ACCESS_REVOKED": "⛔",
    "DOCUMENT_ACCESSED": "🔓",
    "ACCESS_DENIED": "🚫",
    "INTEGRITY_FAILURE": "⚠️",
    "DECRYPTION_FAILED": "❌",
    "EXTERNAL_VERIFICATION": "🧾",
    "ATTACK_SIMULATED": "💥",
    "ACCESS_EXPIRED": "⏱️",
    "CONTENT_SCANNED": "🔍",
    "CONTENT_WARNED": "⚠️",
    "CONTENT_BLOCKED": "🛑",
    "CONTENT_REDACTED": "✂️",
    "CONTENT_RESUBMITTED": "📝",
}

def encrypt_document(file_bytes: bytes):
    document_key = Fernet.generate_key()
    encrypted = Fernet(document_key).encrypt(file_bytes)
    wrapped_key = get_master_fernet().encrypt(document_key).decode()
    return encrypted, wrapped_key

def decrypt_document(doc, encrypted_bytes):
    document_key = get_master_fernet().decrypt(doc["wrapped_key"].encode())
    return Fernet(document_key).decrypt(encrypted_bytes)


def download_filename_and_mime(doc: dict) -> tuple[str, str]:
    if doc.get("download_name") and doc.get("download_mime"):
        return doc["download_name"], doc["download_mime"]
    if doc.get("redacted_before_storage"):
        stem = Path(doc["original_name"]).stem
        return f"{stem}_redacted.txt", "text/plain; charset=utf-8"
    return doc["original_name"], doc.get("mime_type") or "application/octet-stream"


def decrypted_session_key(doc_id: str, user: str) -> str:
    return f"decrypted::{doc_id}::{user}"


def reset_demo():
    if DATA_DIR.exists():
        shutil.rmtree(DATA_DIR)
    for folder in (DATA_DIR, FILES_DIR):
        folder.mkdir(parents=True, exist_ok=True)
    for key in list(st.session_state.keys()):
        if str(key).startswith("decrypted::"):
            del st.session_state[key]
    get_master_fernet()
    add_block("GENESIS", "system", None, {"message": "SecureDoc Chain ledger created"})


def scan_for_storage(raw: bytes, filename: str, classification: str, previous_scan: dict | None = None, is_resubmission: bool = False) -> dict:
    result = scan_content(
        raw,
        filename=filename,
        user_classification=classification,
        previous_scan=previous_scan,
        is_resubmission=is_resubmission,
    )
    result["scanned_at"] = now_iso()
    return result


def render_scan_report(scan: dict):
    render_policy_pill(scan["action"])

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown(f"""
<div class="sd-panel"><div class="sd-panel-title">Category</div>
<div style="font-weight:700;color:#f1f5f9;">{html_lib.escape(scan['label'])}</div></div>""", unsafe_allow_html=True)
    with c2:
        st.markdown(f"""
<div class="sd-panel"><div class="sd-panel-title">PII patterns</div>
<div style="font-weight:700;color:#f1f5f9;">{scan['pii_count']}</div></div>""", unsafe_allow_html=True)
    with c3:
        st.markdown(f"""
<div class="sd-panel"><div class="sd-panel-title">Extraction</div>
<div style="font-weight:700;color:#f1f5f9;">{html_lib.escape(scan['extraction'])}</div></div>""", unsafe_allow_html=True)

    with st.expander("📋 Explainable action log — why this decision?", expanded=True):
        for reason in scan["reasons"]:
            st.markdown(f"- {reason}")
        if scan["scores"]:
            st.markdown("**Category keyword hits**")
            st.json({k: v for k, v in scan["scores"].items() if v > 0} or {"none": 0})
        if scan["pii_preview"]:
            st.markdown("**PII preview (masked)**")
            st.json(scan["pii_preview"])
        if scan.get("redacted_text"):
            st.markdown("**Redacted preview**")
            st.code(scan["redacted_text"][:2000] + ("…" if len(scan["redacted_text"]) > 2000 else ""))


def register_document_from_scan(
    raw: bytes,
    uploaded_name: str,
    mime_type: str,
    classification: str,
    description: str,
    scan: dict,
    owner: str,
    parent_doc_id: str | None = None,
    version: int = 1,
):
    store_bytes = raw
    stored_name_suffix = ""
    if scan["action"] == "redact" and scan.get("redacted_bytes"):
        store_bytes = scan["redacted_bytes"]
        stored_name_suffix = "_redacted"

    plaintext_hash = sha256_bytes(store_bytes)
    encrypted, wrapped_key = encrypt_document(store_bytes)
    encrypted_hash = sha256_bytes(encrypted)
    doc_id = str(uuid.uuid4())[:12]
    stored_name = f"{doc_id}{stored_name_suffix}.secure"
    (FILES_DIR / stored_name).write_bytes(encrypted)

    content_scan = {
        k: v for k, v in scan.items()
        if k not in {"redacted_text", "redacted_bytes"}
    }

    doc = {
        "document_id": doc_id,
        "original_name": uploaded_name,
        "mime_type": mime_type,
        "owner": owner,
        "classification": classification,
        "description": description,
        "created_at": now_iso(),
        "plaintext_hash": plaintext_hash,
        "encrypted_hash": encrypted_hash,
        "wrapped_key": wrapped_key,
        "storage_file": stored_name,
        "allowed_users": [owner],
        "revoked_users": [],
        "user_grants": {owner: {"granted_at": now_iso(), "expires_at": None}},
        "status": "ACTIVE",
        "content_scan": content_scan,
        "content_policy_action": scan["action"],
        "version": version,
        "parent_document_id": parent_doc_id,
        "redacted_before_storage": scan["action"] == "redact",
        "download_name": (
            f"{Path(uploaded_name).stem}_redacted.txt"
            if scan["action"] == "redact" and scan.get("redacted_bytes")
            else uploaded_name
        ),
        "download_mime": (
            "text/plain; charset=utf-8"
            if scan["action"] == "redact" and scan.get("redacted_bytes")
            else mime_type
        ),
    }

    docs = get_documents()
    docs.append(doc)
    save_documents(docs)

    event_map = {
        "safe": "CONTENT_SCANNED",
        "warn": "CONTENT_WARNED",
        "redact": "CONTENT_REDACTED",
    }
    event_type = event_map.get(scan["action"], "CONTENT_SCANNED")
    if parent_doc_id:
        event_type = "CONTENT_RESUBMITTED"

    block = add_block(
        event_type,
        owner,
        doc_id,
        {
            "filename": uploaded_name,
            "classification": classification,
            "content_action": scan["action"],
            "content_label": scan["label"],
            "pii_types": scan["pii_types"],
            "reasons": scan["reasons"],
            "plaintext_hash": plaintext_hash,
            "encrypted_hash": encrypted_hash,
            "version": version,
            "parent_document_id": parent_doc_id,
            "redacted_before_storage": doc["redacted_before_storage"],
        },
    )
    return doc, block


THEME_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:ital,opsz,wght@0,9..40,400;0,9..40,500;0,9..40,600;0,9..40,700;1,9..40,400&family=JetBrains+Mono:wght@400;500&display=swap');

:root {
    --sd-accent: #2dd4bf;
    --sd-accent-2: #38bdf8;
    --sd-ink: #e2e8f0;
    --sd-muted: #94a3b8;
    --sd-card: rgba(15, 23, 42, 0.72);
    --sd-card-border: rgba(45, 212, 191, 0.22);
    --sd-glow: rgba(45, 212, 191, 0.12);
}

html, body, [class*="css"] {
    font-family: 'DM Sans', sans-serif;
}

.block-container { padding-top: 1.25rem; max-width: 1180px; }

/* Hero */
.sd-hero {
    position: relative;
    overflow: hidden;
    padding: 1.75rem 2rem;
    border-radius: 20px;
    margin-bottom: 2rem;
    border: 1px solid var(--sd-card-border);
    background:
        radial-gradient(ellipse 80% 60% at 0% 0%, rgba(45,212,191,.18), transparent 55%),
        radial-gradient(ellipse 60% 50% at 100% 100%, rgba(56,189,248,.12), transparent 50%),
        linear-gradient(145deg, rgba(15,23,42,.95), rgba(30,41,59,.88));
    box-shadow: 0 20px 50px rgba(0,0,0,.25);
}
.sd-hero::before {
    content: "";
    position: absolute;
    inset: 0;
    background: linear-gradient(90deg, transparent, rgba(45,212,191,.04), transparent);
    pointer-events: none;
}
.sd-hero h1 {
    font-size: 2rem;
    font-weight: 700;
    margin: 0 0 .35rem 0;
    letter-spacing: -0.03em;
    background: linear-gradient(135deg, #f8fafc 20%, var(--sd-accent) 80%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    background-clip: text;
}
.sd-hero .tagline { font-size: 1.05rem; color: var(--sd-ink); margin: 0 0 .75rem 0; line-height: 1.5; }
.sd-hero .meta { font-size: .88rem; color: var(--sd-muted); margin: 0; line-height: 1.55; }
.sd-badges { display: flex; flex-wrap: wrap; gap: .5rem; margin-top: 1rem; }
.sd-badge {
    display: inline-flex; align-items: center; gap: .35rem;
    padding: .28rem .7rem; border-radius: 999px; font-size: .75rem; font-weight: 600;
    border: 1px solid rgba(148,163,184,.25);
    background: rgba(15,23,42,.55); color: #cbd5e1;
}

/* Stat cards */
.sd-stats-row {
    margin: 0 0 2rem 0;
    padding-bottom: 0.25rem;
}
div[data-testid="stHorizontalBlock"]:has(.sd-stat) {
    gap: 1.1rem !important;
    align-items: stretch !important;
}
.sd-stat {
    background: var(--sd-card);
    border: 1px solid var(--sd-card-border);
    border-radius: 16px;
    padding: 1.15rem 1.2rem 1.2rem;
    height: 100%;
    min-height: 118px;
    box-shadow: inset 0 1px 0 rgba(255,255,255,.04);
    transition: border-color .2s, transform .2s;
}
.sd-stat:hover { border-color: rgba(45,212,191,.45); transform: translateY(-1px); }
.sd-stat-icon { font-size: 1.35rem; margin-bottom: .5rem; line-height: 1; }
.sd-stat-label {
    font-size: .72rem;
    text-transform: uppercase;
    letter-spacing: .07em;
    color: var(--sd-muted);
    font-weight: 600;
    margin-bottom: .4rem;
}
.sd-stat-value {
    font-size: 1.35rem;
    font-weight: 700;
    color: #f1f5f9;
    margin-top: 0;
    word-break: break-word;
    line-height: 1.25;
}
.sd-stat-value.sm { font-size: .95rem; font-weight: 600; letter-spacing: -0.01em; }
.sd-stat-value.ok { color: #34d399; }
.sd-stat-value.bad { color: #f87171; }

/* Vertical rhythm / section breaks */
.sd-break-sm { height: 1rem; }
.sd-break-md { height: 1.75rem; }
.sd-break-lg { height: 2.5rem; }

/* Quick start expander */
[data-testid="stExpander"] {
    margin-top: 0.25rem !important;
    margin-bottom: 2.25rem !important;
    border: 1px solid rgba(148,163,184,.16) !important;
    border-radius: 14px !important;
    background: rgba(15,23,42,.45) !important;
    overflow: hidden;
}
[data-testid="stExpander"] summary,
[data-testid="stExpander"] .streamlit-expanderHeader {
    padding: 0.85rem 1.1rem !important;
    font-weight: 600 !important;
}
[data-testid="stExpander"] [data-testid="stExpanderDetails"] {
    padding: 0.25rem 1.1rem 1.1rem !important;
}

/* Tabs spacing */
.stTabs {
    margin-top: 0.5rem !important;
    margin-bottom: 1.25rem !important;
}
.stTabs [data-baseweb="tab-panel"] {
    padding-top: 1.25rem !important;
}

/* Section headers */
.sd-section {
    margin: .25rem 0 1.1rem 0;
    padding-bottom: .85rem;
    border-bottom: 1px solid rgba(148,163,184,.15);
}
.sd-section h2 { font-size: 1.35rem; font-weight: 700; margin: 0; color: #f8fafc; letter-spacing: -0.02em; }
.sd-section p { margin: .35rem 0 0 0; color: var(--sd-muted); font-size: .92rem; }
.sd-role {
    display: inline-block; margin-top: .55rem; padding: .2rem .65rem; border-radius: 6px;
    font-size: .72rem; font-weight: 700; text-transform: uppercase; letter-spacing: .05em;
}
.sd-role-owner { background: rgba(45,212,191,.15); color: #5eead4; border: 1px solid rgba(45,212,191,.3); }
.sd-role-recipient { background: rgba(56,189,248,.15); color: #7dd3fc; border: 1px solid rgba(56,189,248,.3); }
.sd-role-audit { background: rgba(167,139,250,.15); color: #c4b5fd; border: 1px solid rgba(167,139,250,.3); }
.sd-role-demo { background: rgba(251,146,60,.15); color: #fdba74; border: 1px solid rgba(251,146,60,.3); }

/* Policy pills */
.sd-pill {
    display: inline-flex; align-items: center; gap: .4rem;
    padding: .45rem 1rem; border-radius: 10px; font-weight: 700; font-size: .9rem;
    margin-bottom: .75rem;
}
.sd-pill-safe { background: rgba(16,185,129,.15); color: #6ee7b7; border: 1px solid rgba(16,185,129,.35); }
.sd-pill-warn { background: rgba(245,158,11,.15); color: #fcd34d; border: 1px solid rgba(245,158,11,.35); }
.sd-pill-block { background: rgba(239,68,68,.15); color: #fca5a5; border: 1px solid rgba(239,68,68,.35); }
.sd-pill-redact { background: rgba(56,189,248,.15); color: #7dd3fc; border: 1px solid rgba(56,189,248,.35); }

/* Content panels */
.sd-panel {
    background: var(--sd-card);
    border: 1px solid rgba(148,163,184,.14);
    border-radius: 14px;
    padding: 1rem 1.15rem;
    margin: .65rem 0 1rem 0;
}
.sd-panel-title { font-size: .8rem; font-weight: 700; text-transform: uppercase; letter-spacing: .06em; color: var(--sd-muted); margin-bottom: .5rem; }

/* Document cards */
.sd-doc-card {
    background: linear-gradient(135deg, rgba(15,23,42,.9), rgba(30,41,59,.65));
    border: 1px solid rgba(148,163,184,.16);
    border-radius: 14px;
    padding: 1rem 1.15rem;
    margin-bottom: .65rem;
}
.sd-doc-card:hover { border-color: rgba(45,212,191,.28); }
.sd-doc-name { font-weight: 700; color: #f1f5f9; font-size: 1rem; }
.sd-doc-meta { font-size: .82rem; color: var(--sd-muted); margin-top: .35rem; font-family: 'JetBrains Mono', monospace; }
.sd-doc-tags { display: flex; flex-wrap: wrap; gap: .4rem; margin-top: .55rem; }
.sd-doc-tag {
    font-size: .7rem; font-weight: 600; padding: .18rem .5rem; border-radius: 6px;
    background: rgba(51,65,85,.6); color: #94a3b8; border: 1px solid rgba(71,85,105,.5);
}

/* Sidebar */
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, rgba(15,23,42,.98), rgba(15,23,42,.92)) !important;
    border-right: 1px solid rgba(45,212,191,.12) !important;
}
.sd-sidebar-brand {
    text-align: center; padding: .5rem 0 1rem 0;
    border-bottom: 1px solid rgba(148,163,184,.12); margin-bottom: .5rem;
}
.sd-sidebar-brand .logo { font-size: 2rem; }
.sd-sidebar-brand .title { font-weight: 700; font-size: 1rem; color: #f1f5f9; }
.sd-sidebar-brand .sub { font-size: .75rem; color: var(--sd-muted); }

/* Tabs */
.stTabs [data-baseweb="tab-list"] { gap: 6px; background: transparent; }
.stTabs [data-baseweb="tab"] {
    background: rgba(30,41,59,.5) !important;
    border-radius: 10px 10px 0 0 !important;
    border: 1px solid transparent !important;
    padding: .55rem 1rem !important;
    font-weight: 600 !important;
    font-size: .88rem !important;
}
.stTabs [aria-selected="true"] {
    background: rgba(45,212,191,.12) !important;
    border-color: rgba(45,212,191,.35) !important;
    color: #5eead4 !important;
}

/* Buttons */
.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #14b8a6, #0891b2) !important;
    border: none !important;
    font-weight: 700 !important;
    border-radius: 10px !important;
    box-shadow: 0 4px 14px rgba(20,184,166,.35) !important;
}
.stButton > button[kind="primary"]:hover {
    box-shadow: 0 6px 20px rgba(20,184,166,.45) !important;
    transform: translateY(-1px);
}

/* Expander */
.streamlit-expanderHeader { font-weight: 600 !important; }

/* Flow guide */
.sd-flow {
    background: rgba(15,23,42,.55);
    border: 1px solid rgba(148,163,184,.12);
    border-radius: 12px;
    padding: 1rem 1.2rem;
    font-size: .9rem;
    line-height: 1.6;
}
code, .stCode { font-family: 'JetBrains Mono', monospace !important; }

/* Streamlit chrome */
#MainMenu { visibility: hidden; }
footer { visibility: hidden; }
header[data-testid="stHeader"] { background: transparent; }
</style>
"""


def inject_theme():
    st.markdown(THEME_CSS, unsafe_allow_html=True)


def render_hero():
    st.markdown("""
<div class="sd-hero">
  <h1>🔐 SecureDoc Chain</h1>
  <p class="tagline">Encrypted document sharing with blockchain-style integrity, smart content policy, and immutable audit evidence.</p>
  <p class="meta">Built by <b>Cryptographiccollective</b> · Cybersecurity Hackathon · Off-chain encryption · On-ledger proof</p>
  <div class="sd-badges">
    <span class="sd-badge">🛡️ Zero-trust access</span>
    <span class="sd-badge">🔍 PII classifier</span>
    <span class="sd-badge">⛓️ Tamper-evident ledger</span>
    <span class="sd-badge">📜 Forensic receipts</span>
  </div>
</div>
""", unsafe_allow_html=True)


def render_stat_cards(docs_count: int, ledger_count: int, identity: str, chain_valid: bool):
    integrity_label = "VALID ✓" if chain_valid else "BROKEN ✗"
    integrity_class = "ok" if chain_valid else "bad"
    identity_class = "sm" if len(identity) > 14 else ""
    st.markdown('<div class="sd-stats-row">', unsafe_allow_html=True)
    cols = st.columns(4, gap="large")
    stats = [
        ("📁", "Documents", str(docs_count), ""),
        ("⛓️", "Ledger blocks", str(ledger_count), ""),
        ("👤", "Identity", identity, identity_class),
        ("🛡️", "Integrity", integrity_label, integrity_class),
    ]
    for col, (icon, label, value, extra) in zip(cols, stats):
        with col:
            title_attr = f' title="{html_lib.escape(identity)}"' if label == "Identity" else ""
            st.markdown(f"""
<div class="sd-stat"{title_attr}>
  <div class="sd-stat-icon">{icon}</div>
  <div class="sd-stat-label">{html_lib.escape(label)}</div>
  <div class="sd-stat-value {extra}">{html_lib.escape(value)}</div>
</div>
""", unsafe_allow_html=True)
    st.markdown("</div>", unsafe_allow_html=True)


def render_section_header(title: str, subtitle: str, role: str = ""):
    role_html = ""
    role_map = {
        "owner": ("sd-role-owner", "Owner"),
        "recipient": ("sd-role-recipient", "Recipient"),
        "audit": ("sd-role-audit", "Audit"),
        "demo": ("sd-role-demo", "Demo"),
    }
    if role in role_map:
        cls, label = role_map[role]
        role_html = f'<span class="sd-role {cls}">{label}</span>'
    st.markdown(f"""
<div class="sd-section">
  <h2>{html_lib.escape(title)}</h2>
  <p>{subtitle}</p>
  {role_html}
</div>
""", unsafe_allow_html=True)


def render_policy_pill(action: str):
    labels = {
        "safe": ("sd-pill-safe", "✓ SAFE — Cleared for registration"),
        "warn": ("sd-pill-warn", "⚠ WARN — Review required"),
        "block": ("sd-pill-block", "✕ BLOCK — Registration denied"),
        "redact": ("sd-pill-redact", "✂ REDACT — Sensitive data masked"),
    }
    cls, label = labels.get(action, ("sd-pill-warn", action.upper()))
    st.markdown(f'<div class="sd-pill {cls}">{label}</div>', unsafe_allow_html=True)


def render_doc_card(doc: dict, grants_summary: str = ""):
    policy = doc.get("content_policy_action", "—")
    st.markdown(f"""
<div class="sd-doc-card">
  <div class="sd-doc-name">📄 {html_lib.escape(doc['original_name'])}</div>
  <div class="sd-doc-meta">ID {html_lib.escape(doc['document_id'])} · v{doc.get('version', 1)}</div>
  <div class="sd-doc-tags">
    <span class="sd-doc-tag">{html_lib.escape(doc['classification'])}</span>
    <span class="sd-doc-tag">policy: {html_lib.escape(policy)}</span>
  </div>
  <div class="sd-doc-meta" style="margin-top:.5rem;font-family:'DM Sans',sans-serif;">{html_lib.escape(grants_summary)}</div>
</div>
""", unsafe_allow_html=True)


st.set_page_config(page_title=APP_NAME, page_icon="🔐", layout="wide", initial_sidebar_state="expanded")

inject_theme()

if not LEDGER_FILE.exists():
    reset_demo()

render_hero()

with st.sidebar:
    st.markdown("""
<div class="sd-sidebar-brand">
  <div class="logo">🔐</div>
  <div class="title">SecureDoc Chain</div>
  <div class="sub">Identity & demo controls</div>
</div>
""", unsafe_allow_html=True)
    st.markdown("##### Switch persona")
    demo_owner = DEMO_OWNER
    demo_recipient = DEMO_RECIPIENT
    c_owner, c_recipient = st.columns(2)
    with c_owner:
        if st.button("👤 Owner", use_container_width=True):
            st.session_state["user"] = demo_owner
            st.rerun()
    with c_recipient:
        if st.button("👤 Team4", use_container_width=True):
            st.session_state["user"] = demo_recipient
            st.rerun()
    current_user = st.text_input(
        "Or type any identity",
        value=st.session_state.get("user", demo_owner),
    )
    current_user = current_user.strip() or demo_owner
    st.session_state["user"] = current_user
    if current_user == demo_owner:
        st.markdown("🟢 **Owner mode** — upload, share & manage documents.")
    elif current_user == demo_recipient:
        st.markdown("🔵 **Recipient mode** — open shared files in the next tab.")
    else:
        st.caption(f"Custom identity: {current_user}")
    st.divider()
    if st.button("♻️ Reset demo", use_container_width=True, type="secondary"):
        reset_demo()
        st.toast("Demo data reset.", icon="✅")
        st.rerun()
    st.caption("⚠️ Prototype: local key storage for offline demo.")

docs = get_documents()
ledger = load_json(LEDGER_FILE, [])
chain_ok, chain_issues = verify_chain()

render_stat_cards(len(docs), len(ledger), current_user, chain_ok)

st.markdown('<div class="sd-break-md"></div>', unsafe_allow_html=True)

with st.expander("📖 Quick start guide", expanded=False):
    st.markdown("""
<div class="sd-flow">

**Three roles — not a linear wizard**

| Step | Who | Tab |
|------|-----|-----|
| 1 | Owner | **Upload & Protect** — scan PII, encrypt, register |
| 2 | Owner | **Grant Access** — share with Team4 (optional expiry) |
| 3 | Recipient | Sidebar → Team4 → **Open Shared File** |
| + | Anyone | **Verify**, **Document History**, **Audit Ledger** |
| Demo | Owner | **Simulate Attack** → retry as Team4 |

</div>
""", unsafe_allow_html=True)

st.markdown('<div class="sd-break-lg"></div>', unsafe_allow_html=True)

tabs = st.tabs([
    "Upload & Protect",
    "Grant Access",
    "Open Shared File",
    "Verify Authenticity",
    "Simulate Attack",
    "Document History",
    "Audit Ledger",
])

with tabs[0]:
    render_section_header(
        "Upload & Protect",
        "Scan for PII and sensitive categories, then encrypt and anchor to the ledger.",
        role="owner",
    )

    upload_mode = st.radio(
        "Upload mode",
        ["New document", "Resubmit edited version"],
        horizontal=True,
        help="Resubmit compares against the previous scan and may block if new sensitive data was added.",
    )

    parent_doc = None
    if upload_mode == "Resubmit edited version":
        owned_for_resubmit = [d for d in get_documents() if d["owner"] == current_user]
        if not owned_for_resubmit:
            st.info("Upload a document first before resubmitting a revised version.")
        else:
            resubmit_labels = {
                f"{d['original_name']} v{d.get('version', 1)} ({d['document_id']})": d
                for d in owned_for_resubmit
            }
            parent_doc = resubmit_labels[
                st.selectbox("Replace which document?", list(resubmit_labels.keys()), key="resubmit_parent")
            ]

    uploaded = st.file_uploader("Choose a document", key="upload_doc", type=["txt", "md", "csv", "docx", "pdf"])

    col_meta1, col_meta2 = st.columns(2)
    with col_meta1:
        classification = st.selectbox(
            "Security classification",
            ["Public", "Internal", "Confidential", "Highly Confidential"],
            index=2,
        )
    with col_meta2:
        description = st.text_input("Purpose / description", placeholder="e.g., Hackathon judging brief")

    scan = None
    if uploaded:
        raw_preview = uploaded.getvalue()
        previous_scan = parent_doc.get("content_scan") if parent_doc else None
        scan = scan_for_storage(
            raw_preview,
            uploaded.name,
            classification,
            previous_scan=previous_scan,
            is_resubmission=parent_doc is not None,
        )
        st.markdown("##### 🔍 Automatic sensitive-data scan")
        if not scan["text_extracted"]:
            st.warning(
                "Limited text could be extracted from this file type. "
                "Scan works best on `.txt`, `.md`, `.csv`, and `.docx` files."
            )
        render_scan_report(scan)

    confirm_warn = True
    if scan and scan["action"] == "warn":
        confirm_warn = st.checkbox(
            "I have reviewed the warnings and still want to register this document.",
            key="confirm_warn_upload",
        )

    register_label = "🔒 Encrypt and register"
    if scan and scan["action"] == "block":
        register_label = "🚫 Blocked by content policy"
    elif scan and scan["action"] == "redact":
        register_label = "✂️ Register redacted version"
    elif upload_mode == "Resubmit edited version":
        register_label = "📝 Scan resubmission and update"

    if uploaded and st.button(register_label, type="primary"):
        if scan["action"] == "block":
            add_block(
                "CONTENT_BLOCKED",
                current_user,
                parent_doc["document_id"] if parent_doc else None,
                {
                    "filename": uploaded.name,
                    "classification": classification,
                    "content_action": "block",
                    "content_label": scan["label"],
                    "pii_types": scan["pii_types"],
                    "reasons": scan["reasons"],
                    "resubmission": parent_doc is not None,
                },
            )
            st.error("Registration blocked. See the explainable action log above.")
        elif scan["action"] == "warn" and not confirm_warn:
            st.error("Confirm that you have reviewed the content warnings.")
        else:
            raw = uploaded.getvalue()
            version = 1
            parent_id = None
            if parent_doc:
                parent_id = parent_doc["document_id"]
                version = parent_doc.get("version", 1) + 1
                docs = get_documents()
                for item in docs:
                    if item["document_id"] == parent_doc["document_id"]:
                        item["status"] = "SUPERSEDED"
                save_documents(docs)

            doc, block = register_document_from_scan(
                raw,
                uploaded.name,
                uploaded.type or "application/octet-stream",
                classification,
                description,
                scan,
                current_user,
                parent_doc_id=parent_id,
                version=version,
            )
            action_msg = {
                "safe": "Document scanned (safe), encrypted and anchored to the ledger.",
                "warn": "Document registered with warnings logged to the ledger.",
                "redact": "Sensitive content was redacted before encryption and registration.",
            }[scan["action"]]
            st.success(action_msg)
            st.code(
                f"Document ID: {doc['document_id']}\n"
                f"Policy: {scan['action']}\n"
                f"SHA-256: {doc['plaintext_hash']}\n"
                f"Block: {block['block_hash']}"
            )
            st.rerun()

    owned = [d for d in get_documents() if d["owner"] == current_user and d["status"] == "ACTIVE"]
    if owned:
        st.markdown("##### Your protected documents")
        for d in owned:
            grants_summary = "Access: " + ", ".join(
                f"{u} ({grant_expiry_label(d, u)})" for u in d["allowed_users"]
            )
            render_doc_card(d, grants_summary)
            if d.get("content_scan", {}).get("reasons"):
                with st.expander(f"Policy log — {d['original_name']}"):
                    for reason in d["content_scan"]["reasons"]:
                        st.markdown(f"- {reason}")

with tabs[1]:
    render_section_header(
        "Grant Access",
        "Control who can open your documents. Permissions are recorded on the audit ledger.",
        role="owner",
    )
    owned = [d for d in get_documents() if d["owner"] == current_user and d["status"] == "ACTIVE"]
    if not owned:
        st.info("Upload a document as the current user first.")
    else:
        labels = {f"{d['original_name']} ({d['document_id']})": d for d in owned}
        selected_label = st.selectbox("Select owned document", list(labels.keys()))
        doc = labels[selected_label]
        recipient = st.text_input("Recipient identity", placeholder="Team4")
        expiry_choice = st.selectbox(
            "Access duration",
            ["No expiry", "1 hour (demo)", "24 hours", "7 days"],
            help="Time-bound sharing mirrors real contracts, NDAs, and temporary contractor access."
        )
        c1, c2 = st.columns(2)
        with c1:
            if st.button("✅ Grant access", use_container_width=True):
                recipient_clean = recipient.strip()
                if not recipient_clean:
                    st.error("Enter a recipient identity.")
                else:
                    expiry_map = {
                        "No expiry": None,
                        "1 hour (demo)": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                        "24 hours": (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(),
                        "7 days": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
                    }
                    expires_at = expiry_map[expiry_choice]
                    docs = get_documents()
                    for item in docs:
                        if item["document_id"] == doc["document_id"]:
                            if recipient_clean not in item["allowed_users"]:
                                item["allowed_users"].append(recipient_clean)
                            if recipient_clean in item["revoked_users"]:
                                item["revoked_users"].remove(recipient_clean)
                            grants = item.setdefault("user_grants", {})
                            grants[recipient_clean] = {
                                "granted_at": now_iso(),
                                "expires_at": expires_at,
                            }
                    save_documents(docs)
                    add_block(
                        "ACCESS_GRANTED",
                        current_user,
                        doc["document_id"],
                        {"recipient": recipient_clean, "expires_at": expires_at or "never"},
                    )
                    expiry_msg = f" until {expires_at}" if expires_at else ""
                    st.success(f"Access granted to {recipient_clean}{expiry_msg}.")
                    st.rerun()
        with c2:
            if st.button("⛔ Revoke access", use_container_width=True):
                recipient_clean = recipient.strip()
                if not recipient_clean:
                    st.error("Enter a recipient identity.")
                elif recipient_clean == current_user:
                    st.error("The owner cannot revoke their own access.")
                else:
                    docs = get_documents()
                    for item in docs:
                        if item["document_id"] == doc["document_id"]:
                            if recipient_clean in item["allowed_users"]:
                                item["allowed_users"].remove(recipient_clean)
                            if recipient_clean not in item["revoked_users"]:
                                item["revoked_users"].append(recipient_clean)
                    save_documents(docs)
                    add_block("ACCESS_REVOKED", current_user, doc["document_id"], {"recipient": recipient_clean})
                    st.warning(f"Access revoked for {recipient_clean}.")
                    st.rerun()
        grant_lines = [
            f"**{u}** — {grant_expiry_label(doc, u)}" for u in doc["allowed_users"]
        ]
        st.markdown('<div class="sd-panel"><div class="sd-panel-title">Active grants</div></div>', unsafe_allow_html=True)
        for line in grant_lines:
            st.markdown(f"- {line}")

with tabs[2]:
    render_section_header(
        "Open Shared File",
        "Verify integrity, decrypt, and download with a forensic access receipt.",
        role="recipient",
    )
    shared_with_me = [
        d for d in get_documents()
        if d["status"] == "ACTIVE"
        and current_user in d.get("allowed_users", [])
        and d["owner"] != current_user
    ]
    if current_user == DEMO_OWNER and not shared_with_me:
        st.info(
            "**Demo tip:** You are the owner, so you already have access to your own files here. "
            "To show the recipient experience: click **👤 Team4** in the sidebar, then come back to this tab."
        )
    available = [
        d for d in get_documents()
        if d["status"] == "ACTIVE" and user_access_valid(d, current_user)[0]
    ]
    expired = [
        d for d in get_documents()
        if d["status"] == "ACTIVE"
        and current_user in d.get("allowed_users", [])
        and not user_access_valid(d, current_user)[0]
    ]
    if expired:
        st.warning(
            f"{len(expired)} document(s) are visible in policy but blocked — "
            "access may have expired or been revoked."
        )
    if not available:
        st.info("No active documents are available to this identity.")
    else:
        labels = {f"{d['original_name']} — owner: {d['owner']} ({d['document_id']})": d for d in available}
        choice = st.selectbox("Available document", list(labels.keys()), key="open_choice")
        doc = labels[choice]
        path = FILES_DIR / doc["storage_file"]
        encrypted = path.read_bytes() if path.exists() else b""
        current_cipher_hash = sha256_bytes(encrypted) if encrypted else ""
        integrity_ok = encrypted and current_cipher_hash == doc["encrypted_hash"]
        access_ok, access_reason = user_access_valid(doc, current_user)

        st.markdown("##### Document details")
        c1, c2 = st.columns(2)
        with c1:
            st.write(f"**Classification:** {doc['classification']}")
            st.write(f"**Owner:** {doc['owner']}")
        with c2:
            st.write(f"**Your access:** {grant_expiry_label(doc, current_user)}")
            integrity_label = "PASS ✓" if integrity_ok else "FAIL ✗"
            st.write(f"**Storage integrity:** {integrity_label}")
        if doc.get("redacted_before_storage"):
            st.caption(
                "This document was stored as a **redacted plain-text** version "
                f"(original: {doc['original_name']}). Download will be a `.txt` file."
            )

        needs_ack = doc["classification"] in ("Confidential", "Highly Confidential")
        ack = True
        if needs_ack:
            ack = st.checkbox(
                "I acknowledge this is classified material and my access will be logged to the audit ledger.",
                key=f"ack_{doc['document_id']}",
            )

        if st.button("🔓 Authorise, verify and decrypt", type="primary", key=f"decrypt_{doc['document_id']}"):
            if not ack:
                st.error("Acknowledge the classification policy before opening this document.")
            elif not access_ok:
                event_type = "ACCESS_EXPIRED" if access_reason and "expired" in access_reason.lower() else "ACCESS_DENIED"
                add_block(event_type, current_user, doc["document_id"], {"reason": access_reason})
                st.error(f"Access denied: {access_reason}")
            elif not integrity_ok:
                add_block("INTEGRITY_FAILURE", current_user, doc["document_id"], {"reason": "Encrypted file hash mismatch"})
                st.error("Decryption blocked because tampering was detected.")
            else:
                try:
                    plaintext = decrypt_document(doc, encrypted)
                    if sha256_bytes(plaintext) != doc["plaintext_hash"]:
                        add_block("INTEGRITY_FAILURE", current_user, doc["document_id"], {"reason": "Plaintext hash mismatch"})
                        st.error("Decrypted content failed integrity verification.")
                    else:
                        block = add_block(
                            "DOCUMENT_ACCESSED",
                            current_user,
                            doc["document_id"],
                            {"result": "verified and decrypted", "classification": doc["classification"]},
                        )
                        chain_ok, _ = verify_chain()
                        certificate = build_trust_certificate(doc, current_user, block, chain_ok)
                        dl_name, dl_mime = download_filename_and_mime(doc)
                        st.session_state[decrypted_session_key(doc["document_id"], current_user)] = {
                            "plaintext": plaintext,
                            "certificate": certificate,
                            "download_name": dl_name,
                            "download_mime": dl_mime,
                            "doc_id": doc["document_id"],
                        }
                        st.rerun()
                except (InvalidToken, ValueError):
                    add_block("DECRYPTION_FAILED", current_user, doc["document_id"], {"reason": "Invalid encrypted content"})
                    st.error("The encrypted content or key is invalid.")

        cache_key = decrypted_session_key(doc["document_id"], current_user)
        cached = st.session_state.get(cache_key)
        if cached and cached.get("doc_id") == doc["document_id"]:
            st.success("Identity authorised. Integrity verified. File ready to download.")
            st.download_button(
                "⬇️ Download verified document",
                data=cached["plaintext"],
                file_name=cached["download_name"],
                mime=cached["download_mime"],
                use_container_width=True,
                key=f"download_doc_{doc['document_id']}_{current_user}",
            )
            st.download_button(
                "📜 Download access receipt (forensic proof)",
                data=json.dumps(cached["certificate"], indent=2),
                file_name=f"access_receipt_{doc['document_id']}_{current_user}.json",
                mime="application/json",
                use_container_width=True,
                key=f"download_receipt_{doc['document_id']}_{current_user}",
            )
            with st.expander("Access receipt preview"):
                st.json(cached["certificate"])

with tabs[3]:
    render_section_header(
        "Verify Authenticity",
        "Compare any copy against the registered SHA-256 fingerprint or scan the QR code.",
        role="audit",
    )
    verify_file = st.file_uploader("Upload a document to compare against the blockchain record", key="verify_file")
    all_docs = get_documents()
    if all_docs:
        labels = {f"{d['original_name']} ({d['document_id']})": d for d in all_docs}
        selected = st.selectbox("Choose registered record", list(labels.keys()), key="verify_record")
        doc = labels[selected]
        st.markdown("#### Portable fingerprint (QR)")
        st.caption(
            "Judges or auditors can photograph this QR and later verify a printed or emailed copy "
            "against the ledger — no need to log into the app."
        )
        payload = qr_payload(doc)
        cqr1, cqr2 = st.columns([1, 2])
        with cqr1:
            st.image(make_qr_image(payload), caption="Document fingerprint QR", width=180)
        with cqr2:
            st.code(payload)
            st.caption("Format: SECUREDOC | document ID | SHA-256 fingerprint")
        if verify_file and st.button("🧾 Verify SHA-256 fingerprint"):
            uploaded_hash = sha256_bytes(verify_file.getvalue())
            match = uploaded_hash == doc["plaintext_hash"]
            add_block(
                "EXTERNAL_VERIFICATION",
                current_user,
                doc["document_id"],
                {"submitted_hash": uploaded_hash, "result": "MATCH" if match else "MISMATCH"}
            )
            if match:
                st.success("AUTHENTIC ✅ — The document exactly matches the registered blockchain fingerprint.")
            else:
                st.error("TAMPERED / DIFFERENT ❌ — The document does not match the registered fingerprint.")
            st.code(f"Registered: {doc['plaintext_hash']}\nSubmitted:  {uploaded_hash}")
    else:
        st.info("No document record exists yet.")

with tabs[4]:
    render_section_header(
        "Simulate Attack",
        "Tamper with encrypted storage, then prove the system blocks unauthorised access.",
        role="demo",
    )
    all_docs = get_documents()
    if all_docs:
        labels = {f"{d['original_name']} ({d['document_id']})": d for d in all_docs}
        selected = st.selectbox("Target encrypted file", list(labels.keys()), key="tamper_target")
        doc = labels[selected]
        c1, c2 = st.columns(2)
        with c1:
            if st.button("💥 Simulate ciphertext tampering", use_container_width=True):
                path = FILES_DIR / doc["storage_file"]
                data = bytearray(path.read_bytes())
                if data:
                    position = min(20, len(data)-1)
                    data[position] = (data[position] + 1) % 256
                    path.write_bytes(bytes(data))
                    add_block("ATTACK_SIMULATED", current_user, doc["document_id"], {"attack": "ciphertext byte modification"})
                    st.error("A byte in the encrypted file was maliciously altered.")
                    st.rerun()
        with c2:
            if st.button("🛠️ Restore by re-encrypting placeholder", use_container_width=True):
                st.info("For a clean repeatable demo, use the sidebar reset and upload the original file again.")
        path = FILES_DIR / doc["storage_file"]
        current_hash = sha256_bytes(path.read_bytes()) if path.exists() else "missing"
        expected_hash = doc["encrypted_hash"]
        st.code(f"Expected ciphertext hash: {expected_hash}\nCurrent ciphertext hash:  {current_hash}")
        if current_hash == expected_hash:
            st.success("Storage is intact.")
        else:
            st.error("Tampering detected. Access and decryption will be blocked.")
    else:
        st.info("Upload a document first.")

with tabs[5]:
    render_section_header(
        "Document History",
        "Full chain of custody — registration, sharing, access, and policy events.",
        role="audit",
    )
    all_docs = get_documents()
    if not all_docs:
        st.info("Upload a document first.")
    else:
        labels = {f"{d['original_name']} ({d['document_id']})": d for d in all_docs}
        selected = st.selectbox("Document", list(labels.keys()), key="custody_doc")
        doc = labels[selected]
        events = document_custody_events(doc["document_id"])
        c1, c2, c3 = st.columns(3)
        c1.metric("Custody events", len(events))
        c2.metric("Current grantees", len(doc["allowed_users"]))
        c3.metric("Content policy", doc.get("content_policy_action", "—"))
        if not events:
            st.info("No ledger events for this document yet.")
        else:
            for block in events:
                icon = EVENT_ICONS.get(block["event_type"], "•")
                st.markdown(f"""
<div class="sd-doc-card" style="padding:.75rem 1rem;">
  <div style="display:flex;align-items:center;gap:.5rem;">
    <span style="font-size:1.1rem;">{icon}</span>
    <span style="font-weight:700;color:#f1f5f9;">{html_lib.escape(block['event_type'])}</span>
    <span style="color:#64748b;font-size:.8rem;">#{block['index']}</span>
  </div>
  <div class="sd-doc-meta">{html_lib.escape(block['actor'])} · {html_lib.escape(block['timestamp'][:19])}Z</div>
</div>
""", unsafe_allow_html=True)
                if block.get("payload"):
                    with st.expander("Event payload", expanded=False):
                        st.json(block["payload"])

with tabs[6]:
    render_section_header(
        "Audit Ledger",
        "Tamper-evident blockchain-style log — export as forensic JSON evidence.",
        role="audit",
    )
    valid, issues = verify_chain()
    if valid:
        st.success("Every block hash and previous-hash link is valid.")
    else:
        st.error("Ledger integrity is broken.")
        for issue in issues:
            st.write(issue)

    ledger = load_json(LEDGER_FILE, [])
    event_filter = st.multiselect(
        "Filter events",
        sorted({b["event_type"] for b in ledger}),
        default=[]
    )
    filtered = [b for b in reversed(ledger) if not event_filter or b["event_type"] in event_filter]
    for block in filtered[:50]:
        with st.expander(f"Block {block['index']} · {block['event_type']} · {block['actor']}"):
            st.json(block)

    st.download_button(
        "⬇️ Export audit ledger",
        data=json.dumps(ledger, indent=2),
        file_name="securedoc_chain_ledger.json",
        mime="application/json",
        use_container_width=True
    )
