"""Pydantic request/response models for the API."""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field


class DetectRequest(BaseModel):
    code: str = Field(..., min_length=1, description="Source code to analyse")
    language: str = Field("auto", description="auto | c | cpp | java | python")
    detector: Optional[str] = Field(None, description="Detector key override")


class LangDetectRequest(BaseModel):
    code: str = Field(..., min_length=1)


class LangDetectResponse(BaseModel):
    language: Optional[str] = None
    confidence: float = 0.0
    scores: dict = {}


class FixRequest(BaseModel):
    code: str = Field(..., min_length=1)
    language: str = Field("auto")
    cwe: Optional[str] = Field(None, description="CWE id; auto-detected if omitted")


class FixResponse(BaseModel):
    available: bool = False
    fixed_code: Optional[str] = None
    explanation: str = ""
    diff: str = ""
    verified: Optional[dict] = None
    notes: list = []
    kind: str = "patch"          # "patch" | "guidance"
    cwe: Optional[str] = None
    language: Optional[str] = None


class FunctionFinding(BaseModel):
    func_name: str
    start_line: int
    end_line: int
    is_vulnerable: bool
    score: float
    predicted_cwe: Optional[str] = None
    cwe_confidence: Optional[float] = None
    signals: list[str] = []


class MatchInfo(BaseModel):
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    similarity: float
    func_name: Optional[str] = None
    source: Optional[str] = None
    snippet: Optional[str] = None


class RemediationInfo(BaseModel):
    available: bool
    strategy: Optional[str] = None
    suggestion: Optional[str] = None
    reference_fix: Optional[str] = None
    verification: Optional[dict] = None
    autofix: Optional[dict] = None


class DetectResponse(BaseModel):
    language: str
    language_auto_detected: bool = False
    language_confidence: Optional[float] = None
    is_vulnerable: bool
    score: float
    predicted_cwe: Optional[str] = None
    cwe_confidence: Optional[float] = None
    detector: str
    signals: list[str] = []
    metrics: dict = {}
    functions: list[FunctionFinding] = []
    match: Optional[MatchInfo] = None
    remediation: Optional[RemediationInfo] = None


class ScanGithubRequest(BaseModel):
    repo_url: str = Field(..., description="Public GitHub repo URL")
    max_files: int = Field(150, ge=1, le=1000)


class MatchRequest(BaseModel):
    code: str
    language: str = "python"
    top_k: int = 5


class MatchResponse(BaseModel):
    matches: list[MatchInfo] = []


class StatsResponse(BaseModel):
    dataset: dict
    model: Optional[dict] = None
    detectors: list[str] = []
