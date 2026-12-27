"""Build a deterministic, provenance-aware JSONL corpus from repository documentation."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime,timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT=ROOT/"rag"/"build"/"corpus.jsonl"
INCLUDE_SUFFIXES={".md",".yaml",".yml"}
EXCLUDED_PARTS={".git",".venv","__pycache__","build","dist","customer-data","secrets"}
SECRET_PATTERNS=[
    re.compile(r"(?i)(password|passwd|api[_-]?key|secret|token)\s*[:=]\s*[^\s]{8,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]

def _safe(path:Path)->bool:
    return path.suffix.lower() in INCLUDE_SUFFIXES and not any(part in EXCLUDED_PARTS for part in path.parts)

def _split_sections(text:str,max_chars:int=2200)->list[str]:
    sections:list[str]=[]
    current:list[str]=[]
    for line in text.splitlines():
        if line.startswith("#") and current:
            sections.extend(_split_block("\n".join(current),max_chars))
            current=[line]
        else:
            current.append(line)
    if current:
        sections.extend(_split_block("\n".join(current),max_chars))
    return [part.strip() for part in sections if part.strip()]

def _split_block(block:str,max_chars:int)->list[str]:
    if len(block)<=max_chars:
        return [block]
    paragraphs=block.split("\n\n")
    chunks:list[str]=[]
    current=""
    for paragraph in paragraphs:
        candidate=f"{current}\n\n{paragraph}".strip()
        if current and len(candidate)>max_chars:
            chunks.append(current)
            current=paragraph
        else:
            current=candidate
        while len(current)>max_chars:
            cut=current.rfind("\n",0,max_chars)
            if cut<max_chars//2:
                cut=max_chars
            chunks.append(current[:cut].strip())
            current=current[cut:].strip()
    if current:
        chunks.append(current)
    return chunks

def build_corpus(root:Path=ROOT,output:Path=DEFAULT_OUTPUT)->int:
    output.parent.mkdir(parents=True,exist_ok=True)
    records:list[dict[str,object]]=[]
    for path in sorted(root.rglob("*")):
        if not path.is_file() or not _safe(path.relative_to(root)):
            continue
        raw=path.read_text(encoding="utf-8",errors="replace")
        if any(pattern.search(raw) for pattern in SECRET_PATTERNS):
            continue
        digest=hashlib.sha256(raw.encode("utf-8")).hexdigest()
        relative=path.relative_to(root).as_posix()
        for index,chunk in enumerate(_split_sections(raw)):
            records.append({
                "chunk_id":f"{digest[:16]}:{index}",
                "source_id":"t-forticheck-repository",
                "source_url":f"https://github.com/uaydinli/t-forticheck/blob/work/nspm-foundation/{relative}",
                "source_path":relative,
                "content_hash":digest,
                "license":"project-internal",
                "source_type":"authored_documentation",
                "retrieved_at":datetime.now(timezone.utc).isoformat(),
                "language":"mixed",
                "derived":False,
                "confidence":1.0,
                "text":chunk,
            })
    with output.open("w",encoding="utf-8") as stream:
        for record in records:
            stream.write(json.dumps(record,ensure_ascii=False,sort_keys=True)+"\n")
    return len(records)

if __name__=="__main__":
    print(f"Created {build_corpus()} RAG chunks")
