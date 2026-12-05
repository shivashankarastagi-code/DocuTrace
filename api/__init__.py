"""DocuTrace HTTP API package.

Provides a thin ASGI wrapper around the existing Python forensic pipeline
(core.pipeline.run_all) and report generators (report.builder, report.pdf_builder)
without altering any backend forensic logic.
"""
