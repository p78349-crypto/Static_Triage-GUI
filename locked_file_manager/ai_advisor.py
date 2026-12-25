"""Optional local LLM advisor for locked-file & persistence summaries."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from locked_file_manager.ai_context import (
    extract_deobfuscated_clues,
    extract_triage_metadata,
    summarize_history_deltas,
)


def build_locked_file_llm_payload(
    diag: dict[str, Any],
    trace: dict[str, Any],
    history: list[dict[str, Any]] | None = None,
    triage_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build compact payload with deobfuscation, FP meta & history deltas."""
    target_path = str(diag.get("path") or "")
    sha256 = str(diag.get("sha256") or "")
    clues = (trace.get("clues") or [])[:30]
    return {
        "file": target_path,
        "exists": bool(diag.get("exists")),
        "size_bytes": diag.get("size_bytes", 0),
        "sha256": sha256,
        "protected": bool(diag.get("protected")),
        "readonly": bool(diag.get("readonly")),
        "abnormal_name": diag.get("abnormal_name") or [],
        "causes": diag.get("causes") or [],
        "locking_processes": diag.get("locking_processes") or [],
        "zone_info": diag.get("zone_info") or {},
        "triage_metadata": extract_triage_metadata(target_path, triage_report),
        "persistence_scan_status": trace.get("scan_status", "unknown"),
        "cloud_sync_hint": trace.get("cloud_sync_hint"),
        "persistence_clues": clues,
        "deobfuscated_clues": extract_deobfuscated_clues(clues),
        "persistence_errors": (trace.get("errors") or [])[:10],
        "history_delta_summary": summarize_history_deltas(
            history or [], target_path, sha256
        ),
    }


def _lang_instruction(lang: str) -> str:
    if lang == "en":
        return "Respond in English. Preserve file paths, hashes, commands, and tool names as-is. Do not output thinking blocks."
    if lang == "ja":
        return "Respond in Japanese. Preserve file paths, hashes, commands, and tool names as-is."
    if lang == "zh-CN":
        return "Respond in Simplified Chinese. Preserve file paths, hashes, commands, and tool names as-is."
    if lang == "zh-TW":
        return "Respond in Traditional Chinese. Preserve file paths, hashes, commands, and tool names as-is."
    return "반드시 한국어로만 답변하세요. 단, 파일 경로·해시·명령어·도구명 등 고유 식별자는 원문을 유지하고 내부 추론 과정은 출력하지 마세요."


def query_locked_file_ai_summary(
    diag: dict[str, Any],
    trace: dict[str, Any],
    base_url: str,
    model: str,
    *,
    history: list[dict[str, Any]] | None = None,
    triage_report: dict[str, Any] | None = None,
    lang: str = "ko",
    timeout: int = 60,
) -> str:
    """Ask a local OpenAI-compatible LLM to explain lock/resurrection clues."""
    url = base_url.strip()
    mdl = model.strip()
    if not url or not mdl:
        return (
            "[안내] '설정 · AI' 탭에서 로컬 LLM URL과 모델명을 입력하면 "
            "AI 원인 요약을 사용할 수 있습니다."
        )

    endpoint = url.rstrip("/") + "/chat/completions"
    payload = build_locked_file_llm_payload(
        diag, trace, history=history, triage_report=triage_report
    )
    payload_text = json.dumps(payload, ensure_ascii=False, indent=2)
    if len(payload_text) > 16000:
        payload_text = payload_text[:16000] + "\n... (truncated)"

    lang_rule = _lang_instruction(lang)
    system_prompt = (
        "당신은 방어 전용 Windows 파일 잠금·재생성 트리아지 보조 분석가입니다. "
        "단서가 존재하는 항목만 선택해 다음 순서로 간결히 정리하세요: "
        "[1. 숨은 명령·경로 해독] -> [2. 정상/악성 맥락(오탐 여부)] -> "
        "[3. 재등장 주기 패턴] -> [4. 맞춤 복구 체크리스트]. "
        "제공된 JSON 외 추측이나 자동 강제 삭제·레지스트리 삭제 명령은 "
        "권하지 마세요. " + lang_rule
    )
    user_prompt = (
        "다음 잠긴 파일 진단·지속성·이력 결과를 요약해 주세요:\n\n"
        f"```json\n{payload_text}\n```\n\n{lang_rule}"
    )

    body = {
        "model": mdl,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        from local_triage import strip_llm_reasoning

        return strip_llm_reasoning(str(data["choices"][0]["message"]["content"]))
    except urllib.error.URLError as exc:
        return f"[LLM 연결 실패: {endpoint} — {exc}]"
    except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
        return f"[LLM 응답 파싱 실패: {exc}]"
