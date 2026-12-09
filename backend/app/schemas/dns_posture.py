from __future__ import annotations

from typing import Literal

from pydantic import BaseModel

PostureGrade = Literal["A", "B", "C", "D", "F", "unknown"]
PostureSeverity = Literal["critical", "high", "medium", "low"]


class DomainPostureFinding(BaseModel):
    code: str
    severity: PostureSeverity
    title: str
    detail: str
    remediation: str
    subject: str | None = None
    target: str | None = None
    provider: str | None = None


class DomainPostureItem(BaseModel):
    domain: str
    grade: PostureGrade
    score: int | None = None
    has_dns_data: bool
    spf_record: str | None = None
    dmarc_record: str | None = None
    dmarc_policy: str | None = None
    caa_present: bool = False
    mx_count: int = 0
    takeover_candidates: int = 0
    findings: list[DomainPostureFinding]


class DNSPostureSummary(BaseModel):
    total_domains: int
    evaluated_domains: int
    grade_counts: dict[str, int]
    high_or_critical_findings: int
    takeover_risks: int


class DNSPostureResponse(BaseModel):
    domains: list[DomainPostureItem]
    summary: DNSPostureSummary
