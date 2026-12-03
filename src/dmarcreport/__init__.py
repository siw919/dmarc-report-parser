"""Read DMARC aggregate (rua) reports safely and see who sends mail as your domain."""
from __future__ import annotations

__version__ = "0.1.0"

from .report import (  # noqa: E402
    DomainTotal,
    Report,
    ReportError,
    SenderTotal,
    Source,
    aggregate,
    load,
    parse,
    xml_documents,
)

__all__ = ["DomainTotal", "Report", "ReportError", "SenderTotal", "Source",
           "aggregate", "load", "parse", "xml_documents", "__version__"]
