from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import ForeignKey, String, Text, JSON, DateTime
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class PipelineRun(Base):
    __tablename__ = "pipeline_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[str] = mapped_column(String(200), unique=True, index=True)  # blocks duplicates
    schema_version: Mapped[str] = mapped_column(String(10))
    repository: Mapped[str] = mapped_column(String(300))
    commit_sha: Mapped[str] = mapped_column(String(100))
    branch: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(timezone.utc)
    )
    scanner_runs: Mapped[list["ScannerRun"]] = relationship(
        back_populates="pipeline_run", cascade="all, delete-orphan"
    )
    gate_decision: Mapped[Optional["GateDecision"]] = relationship(
        back_populates="pipeline_run", uselist=False, cascade="all, delete-orphan"
    )


class ScannerRun(Base):
    __tablename__ = "scanner_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    pipeline_run_id: Mapped[int] = mapped_column(ForeignKey("pipeline_runs.id"))
    tool: Mapped[str] = mapped_column(String(50))
    tool_version: Mapped[Optional[str]] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(20))        # completed / error / skipped
    duration_ms: Mapped[Optional[int]]
    error: Mapped[Optional[str]] = mapped_column(Text)     # redacted text only
    pipeline_run: Mapped["PipelineRun"] = relationship(back_populates="scanner_runs")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scanner_run", cascade="all, delete-orphan"
    )


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    scanner_run_id: Mapped[int] = mapped_column(ForeignKey("scanner_runs.id"))
    rule_id: Mapped[str] = mapped_column(String(100))
    category: Mapped[Optional[str]] = mapped_column(String(100))
    severity: Mapped[str] = mapped_column(String(20))
    confidence: Mapped[Optional[str]] = mapped_column(String(20))
    file: Mapped[Optional[str]] = mapped_column(String(500))
    line: Mapped[Optional[int]]
    message: Mapped[Optional[str]] = mapped_column(Text)
    evidence: Mapped[Optional[str]] = mapped_column(Text)  # redacted only
    recommendation: Mapped[Optional[str]] = mapped_column(Text)
    package: Mapped[Optional[str]] = mapped_column(String(200))
    installed_version: Mapped[Optional[str]] = mapped_column(String(50))
    fixed_version: Mapped[Optional[str]] = mapped_column(String(50))
    scanner_run: Mapped["ScannerRun"] = relationship(back_populates="findings")


class GateDecision(Base):
    __tablename__ = "gate_decisions"
    id: Mapped[int] = mapped_column(primary_key=True)
    pipeline_run_id: Mapped[int] = mapped_column(
        ForeignKey("pipeline_runs.id"), unique=True  # one decision per run
    )
    decision: Mapped[str] = mapped_column(String(20))      # APPROVED / REJECTED
    reasons: Mapped[list] = mapped_column(JSON, default=list)
    policy_version: Mapped[str] = mapped_column(String(10))
    pipeline_run: Mapped["PipelineRun"] = relationship(back_populates="gate_decision")