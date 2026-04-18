"""Phase 8 report generator.

HTML is always produced; PDF is best-effort via WeasyPrint (depends on
GTK/Cairo native libs which are a pain on Windows). Both outputs share
the same Jinja template and the same aggregated view-model so a fix or
styling tweak applies to both channels at once.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from loguru import logger

from reporting.data import ReportData, gather_report_data

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
TEMPLATE_NAME = "report.html.j2"


@dataclass(slots=True)
class ReportPaths:
    html: Path
    pdf: Path | None


def _strip_outer_svg_wrappers(svg: str) -> str:
    """Remove XML prolog / DOCTYPE so the SVG embeds cleanly inline."""
    svg = re.sub(r"<\?xml[^?]*\?>", "", svg)
    svg = re.sub(r"<!DOCTYPE[^>]*>", "", svg, flags=re.IGNORECASE)
    return svg.strip()


class ReportGenerator:
    """Glue between ``gather_report_data`` and the Jinja template."""

    def __init__(
        self,
        config: dict[str, Any],
        *,
        templates_dir: Path = TEMPLATES_DIR,
    ) -> None:
        self.config = config
        reporting_cfg = config.get("reporting", {}) or {}
        self.out_dir = Path(reporting_cfg.get("output_dir", "reports"))
        self.include_heatmap = bool(reporting_cfg.get("include_attack_heatmap", True))
        self.env = Environment(
            loader=FileSystemLoader(templates_dir),
            autoescape=select_autoescape(["html", "xml"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------

    def _load_attack_heatmap(self) -> str | None:
        if not self.include_heatmap:
            return None
        svg_path = Path("docs/attack_heatmap.svg")
        if not svg_path.exists():
            logger.debug("[report] no attack heatmap at {} - skipping embed", svg_path)
            return None
        try:
            raw = svg_path.read_text(encoding="utf-8")
            return _strip_outer_svg_wrappers(raw)
        except OSError as exc:
            logger.warning("[report] failed to read {}: {}", svg_path, exc)
            return None

    def build_view_model(self) -> ReportData:
        heatmap = self._load_attack_heatmap()
        data = gather_report_data(self.config, attack_heatmap_svg=heatmap)
        return data

    def render_html(self, data: ReportData) -> str:
        template = self.env.get_template(TEMPLATE_NAME)
        return template.render(data=data)

    # ------------------------------------------------------------------
    # Output
    # ------------------------------------------------------------------

    def _ensure_out_dir(self) -> Path:
        self.out_dir.mkdir(parents=True, exist_ok=True)
        return self.out_dir

    def _default_basename(self) -> str:
        return f"ir_report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"

    def generate(
        self,
        *,
        html_path: Path | None = None,
        pdf: bool = False,
        pdf_path: Path | None = None,
    ) -> ReportPaths:
        """Render the report. PDF step is best-effort and fail-soft."""
        self._ensure_out_dir()
        if html_path is None:
            html_path = self.out_dir / f"{self._default_basename()}.html"
        html_path = Path(html_path)

        data = self.build_view_model()
        html = self.render_html(data)
        html_path.write_text(html, encoding="utf-8")
        logger.info("[report] wrote HTML report: {}", html_path)

        produced_pdf: Path | None = None
        if pdf:
            target = Path(pdf_path) if pdf_path else html_path.with_suffix(".pdf")
            produced_pdf = self._generate_pdf(html, target)

        return ReportPaths(html=html_path, pdf=produced_pdf)

    def _generate_pdf(self, html: str, target: Path) -> Path | None:
        try:
            # Lazy import: WeasyPrint drags in GTK/Cairo at import time,
            # and we don't want to fail the HTML path if those libs are
            # absent on Windows.
            from weasyprint import HTML  # type: ignore
        except Exception as exc:
            logger.warning(
                "[report] WeasyPrint unavailable ({}). HTML produced; "
                "install GTK3 runtime if you need PDF.",
                exc,
            )
            return None

        try:
            HTML(string=html, base_url=str(Path.cwd())).write_pdf(target)
        except Exception as exc:
            logger.warning(
                "[report] PDF rendering failed ({}). "
                "Open the HTML in any browser and print-to-PDF as a fallback.",
                exc,
            )
            return None

        logger.info("[report] wrote PDF report: {}", target)
        return target
