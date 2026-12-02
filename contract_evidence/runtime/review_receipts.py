"""Collect or replay a structured review under one explicit reasoning setting."""
from hashlib import sha256
import json
from pathlib import Path
import re
import time

from contract_evidence.learning.small_model_training import atomic_json
from contract_evidence.runtime import opencode_go as go


class ReviewReceipts:
    def __init__(self, directory, case_id, *, effort, offline=False):
        if not re.fullmatch(r"[A-Za-z0-9_-]+", case_id) or effort not in ("low", "medium", "high"):
            raise ValueError("Invalid case identifier or reasoning effort")
        self.directory = Path(directory) / "receipts" / case_id
        self.case_id = case_id
        self.effort = effort
        self.offline = offline
        self.receipts = {}
        self.errors = {}
        self.client = None

    def call(self, key, request, parser, fallback, limit=1280):
        if not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*",key) or key in self.receipts:
            raise ValueError("Invalid or repeated stage key")
        messages, schema = request
        fingerprint = go.request_fingerprint(go.DEFAULT_MODEL,*request,limit,reasoning_effort=self.effort)
        path = self.directory / (key + ".json")
        if path.exists():
            receipt = json.loads(path.read_bytes())
        elif self.offline:
            raise FileNotFoundError(path)
        else:
            if self.client is None:
                self.client = go.OpenCodeGo(timeout=180,reasoning_effort=self.effort)
            for attempt in range(4):
                try:
                    receipt = self.client.complete(messages,schema,limit,conversation=self.case_id+"/"+key)
                    break
                except OSError as exc:
                    failure = str(exc)
                    transient = re.search(r"HTTP (408|429|5\d\d)|timed out|connection|reset by peer",failure,re.I)
                    exhausted = re.search(r"quota.exceeded|usage limit|insufficient.quota|rate.limit.*reset",failure,re.I)
                    if not transient or exhausted or attempt==3:
                        raise
                    time.sleep(2**(attempt+1))
        normalized = go.parse_response(receipt["response"],go.DEFAULT_MODEL,limit)
        if receipt != dict(normalized,prompt_sha256=fingerprint):
            raise ValueError("Review fingerprint or provider response differs for "+str(path))
        if not path.exists():
            atomic_json(path,receipt)
        self.receipts[key] = dict(sha256=sha256(path.read_bytes()).hexdigest(), response_id=normalized["response_id"],
                                  input_tokens=normalized["input_tokens"], output_tokens=normalized["output_tokens"],
                                  finish=normalized["finish_reason"])
        if normalized["finish_reason"]!="stop":
            self.errors[key] = normalized["error"] or normalized["finish_reason"]
            return fallback
        try:
            return parser(normalized["raw"])
        except ValueError as exc:
            self.errors[key] = str(exc)
            return fallback
