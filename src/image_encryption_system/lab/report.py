"""A lab report as one self-contained HTML file.

The scorecard partial is the same one the web page renders; here the
stylesheets are inlined and every image is a data URI, so the file opens
anywhere with no server and no network.
"""

from __future__ import annotations

from importlib import resources

from jinja2 import Environment, PackageLoader, select_autoescape
from markupsafe import Markup

from .runner import LabReport

_ENVIRONMENT = Environment(
    loader=PackageLoader("image_encryption_system", "templates"),
    autoescape=select_autoescape(["html"]),
    keep_trailing_newline=True,
)


def _stylesheets() -> str:
    css = resources.files("image_encryption_system") / "static" / "css"
    return "\n".join((css / name).read_text(encoding="utf-8") for name in ("styles.css", "lab.css"))


def render_standalone_html(
    report: LabReport,
    *,
    back: tuple[str, str] | None = None,
    note: str | None = None,
    timing: bool = True,
) -> str:
    """The report as one HTML file.

    ``back`` is an ``(href, label)`` link shown above the title, and ``note``
    replaces the generation time. ``timing=False`` leaves out the speed rows,
    which measure the machine that ran the lab: the public site's report is
    built with a fixed key and nonces and must be the same on every build.
    """
    data = report.to_dict()
    if not timing:
        for row in data["results"]:
            row["metrics"] = [metric for metric in row["metrics"] if metric["key"] != "speed"]
    template = _ENVIRONMENT.get_template("lab_report_standalone.html")
    css = Markup(_stylesheets())
    return template.render(report=data, css=css, back=back, note=note)
