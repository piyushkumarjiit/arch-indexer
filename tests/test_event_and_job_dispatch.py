# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Spring @EventListener dispatch, async job-ID dispatch, and polyglot HTTP sidecars."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph, load_graph


def _write_files(repo: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _index_repo(tmp_path: Path, files: dict[str, str]) -> dict:
    repo = tmp_path / "repo"
    _write_files(repo, files)
    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)
    return load_graph(repo / "docs" / "graph.json")


def test_spring_event_listener_dispatch_and_negative_control(tmp_path: Path) -> None:
    graph = _index_repo(
        tmp_path,
        {
            "app/pom.xml": "<project><artifactId>app</artifactId></project>",
            "app/src/main/java/demo/OrderCreatedEvent.java": (
                "package demo;\npublic record OrderCreatedEvent(String id) {}\n"
            ),
            "app/src/main/java/demo/PaymentFailedEvent.java": (
                "package demo;\npublic record PaymentFailedEvent(String id) {}\n"
            ),
            "app/src/main/java/demo/OrderService.java": (
                "package demo;\n"
                "import org.springframework.context.ApplicationEventPublisher;\n"
                "public class OrderService {\n"
                "    private ApplicationEventPublisher publisher;\n"
                "    public void createOrder(String id) {\n"
                "        publisher.publishEvent(new OrderCreatedEvent(id));\n"
                "    }\n"
                "    public void publishExternal(String id) {\n"
                "        publisher.publishEvent(new ExternalAuditEvent(id));\n"
                "    }\n"
                "}\n"
            ),
            "app/src/main/java/demo/OrderListeners.java": (
                "package demo;\n"
                "import org.springframework.context.event.EventListener;\n"
                "public class OrderListeners {\n"
                "    @EventListener\n"
                "    public void onOrder(OrderCreatedEvent event) {}\n"
                "    @EventListener\n"
                "    public void onPaymentFailed(PaymentFailedEvent event) {}\n"
                "    @EventListener(classes = "
                "{OrderCreatedEvent.class, PaymentFailedEvent.class})\n"
                "    public void onAny(Object event) {}\n"
                "    @EventListener\n"
                "    public void onExternalAudit(ExternalAuditEvent event) {}\n"
                "}\n"
            ),
        },
    )

    nodes_by_id = {n["id"]: n for n in graph["nodes"]}
    create_node = next(
        n for n in graph["nodes"] if n["symbol"].endswith("OrderService.createOrder")
    )
    publish_ext_node = next(
        n for n in graph["nodes"] if n["symbol"].endswith("OrderService.publishExternal")
    )
    on_order_node = next(
        n for n in graph["nodes"] if n["kind"] == "entrypoint" and n["symbol"] == "onOrder"
    )
    on_payment_node = next(
        n for n in graph["nodes"] if n["kind"] == "entrypoint" and n["symbol"] == "onPaymentFailed"
    )
    on_any_node = next(
        n for n in graph["nodes"] if n["kind"] == "entrypoint" and n["symbol"] == "onAny"
    )
    on_ext_node = next(
        n
        for n in graph["nodes"]
        if n["kind"] == "entrypoint" and n["symbol"] == "onExternalAudit"
    )

    pub_targets = {
        e["target"]
        for e in graph["edges"]
        if e["source"] == create_node["id"] and e["kind"] == "publishes"
    }
    ext_pub_targets = {
        e["target"]
        for e in graph["edges"]
        if e["source"] == publish_ext_node["id"] and e["kind"] == "publishes"
    }
    assert on_order_node["id"] in pub_targets
    assert on_any_node["id"] in pub_targets
    assert on_payment_node["id"] not in pub_targets
    assert on_ext_node["id"] in ext_pub_targets
    assert on_order_node["id"] not in ext_pub_targets
    assert not any(
        e["target"] == on_payment_node["id"] and e["kind"] == "publishes"
        for e in graph["edges"]
        if e["source"] in nodes_by_id
    )


def test_async_job_id_dispatch_direct_and_one_hop_constructor(tmp_path: Path) -> None:
    graph = _index_repo(
        tmp_path,
        {
            "app/pom.xml": "<project><artifactId>app</artifactId></project>",
            "app/src/main/java/demo/JobSubmissionRequest.java": (
                "package demo;\n"
                "public class JobSubmissionRequest {\n"
                "    public JobSubmissionRequest(String actionId, String docId) {}\n"
                "}\n"
            ),
            "app/src/main/java/demo/JobService.java": (
                "package demo;\n"
                "public class JobService {\n"
                "    public void submit(JobSubmissionRequest req) {}\n"
                "    public void submit(String actionId, String docId) {}\n"
                "}\n"
            ),
            "app/src/main/java/demo/LsqmDocumentSummaryController.java": (
                "package demo;\n"
                "public class LsqmDocumentSummaryController {\n"
                "    private JobService jobService;\n"
                "    public void triggerSummary(String docId) {\n"
                "        var jobRequest = new JobSubmissionRequest(\n"
                '            "LSQM.DOCUMENT.SUMMARIZE", docId);\n'
                "        jobService.submit(jobRequest);\n"
                "    }\n"
                "    public void triggerDirect(String docId) {\n"
                '        jobService.submit("ORDER.PROCESS", docId);\n'
                "    }\n"
                "    public void triggerInline(String docId) {\n"
                "        jobService.submit(new JobSubmissionRequest("
                '"LSQM.DOCUMENT.SUMMARIZE", docId));\n'
                "    }\n"
                "    public void triggerInlineExternal(String docId) {\n"
                "        jobService.submit(new ExternalJobRequest("
                '"LSQM.DOCUMENT.SUMMARIZE", docId));\n'
                "    }\n"
                "    public void triggerInlineMultiline(String docId) {\n"
                "        jobService.submit(\n"
                "            new JobSubmissionRequest(\n"
                '                "LSQM.DOCUMENT.SUMMARIZE", docId)\n'
                "        );\n"
                "    }\n"
                "}\n"
            ),
            "app/src/main/java/demo/LsqmDocumentSummarizeJobExecutor.java": (
                "package demo;\n"
                "public class LsqmDocumentSummarizeJobExecutor {\n"
                '    public static final String ACTION_ID = "LSQM.DOCUMENT.SUMMARIZE";\n'
                "    public void execute() {}\n"
                "}\n"
            ),
            "app/src/main/java/demo/OrderProcessJobHandler.java": (
                "package demo;\n"
                "public class OrderProcessJobHandler {\n"
                '    public static final String JOB_TYPE = "ORDER.PROCESS";\n'
                "    public void handle() {}\n"
                "}\n"
            ),
            "app/src/main/java/demo/UnusedJobExecutor.java": (
                "package demo;\n"
                "public class UnusedJobExecutor {\n"
                '    public static final String ACTION_ID = "UNUSED.JOB";\n'
                "    public void execute() {}\n"
                "}\n"
            ),
        },
    )

    by_sym = {n["symbol"]: n["id"] for n in graph["nodes"]}
    summary_ctrl = by_sym["demo.LsqmDocumentSummaryController.triggerSummary"]
    direct_ctrl = by_sym["demo.LsqmDocumentSummaryController.triggerDirect"]
    inline_ctrl = by_sym["demo.LsqmDocumentSummaryController.triggerInline"]
    inline_ext_ctrl = by_sym["demo.LsqmDocumentSummaryController.triggerInlineExternal"]
    inline_multi_ctrl = by_sym["demo.LsqmDocumentSummaryController.triggerInlineMultiline"]
    summary_exec = by_sym["demo.LsqmDocumentSummarizeJobExecutor.execute"]
    order_handler = by_sym["demo.OrderProcessJobHandler.handle"]
    unused_exec = by_sym.get("demo.UnusedJobExecutor.execute")

    edges = {(e["source"], e["target"], e["kind"]) for e in graph["edges"]}
    assert (summary_ctrl, summary_exec, "calls") in edges
    assert (direct_ctrl, order_handler, "calls") in edges
    assert (inline_ctrl, summary_exec, "calls") in edges
    assert (inline_ext_ctrl, summary_exec, "calls") in edges
    assert (inline_multi_ctrl, summary_exec, "calls") in edges
    for e in graph["edges"]:
        if e["kind"] == "calls" and e["source"] in (
            summary_ctrl,
            direct_ctrl,
            inline_ctrl,
            inline_ext_ctrl,
            inline_multi_ctrl,
        ):
            assert "target_role" in e.get("metadata", {})
            assert "signal" in e.get("metadata", {})
    if unused_exec is not None:
        assert not any(e["target"] == unused_exec for e in graph["edges"])


def test_polyglot_http_sidecar_links_compose_and_java_client(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write_files(
        repo,
        {
            "compose.yaml": (
                "services:\n"
                "  app:\n"
                "    build: .\n"
                "    environment:\n"
                "      ACP_VOICE_SIDECAR_URL: http://whisper:8000\n"
                "  whisper:\n"
                "    build:\n"
                "      context: ./whisper\n"
                "    healthcheck:\n"
                '      test: ["CMD", "curl", "-f", "http://localhost:8000/health"]\n'
            ),
            "whisper/app.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                '@app.get("/health")\n'
                "def health():\n"
                '    return {"ok": True}\n'
                '@app.post("/transcribe")\n'
                "def transcribe():\n"
                '    return {"text": ""}\n'
            ),
            "app/pom.xml": "<project><artifactId>app</artifactId></project>",
            "app/src/main/resources/application.yml": (
                "acp:\n  voice:\n    sidecar-url: ${ACP_VOICE_SIDECAR_URL:}\n"
            ),
            "app/src/main/java/demo/HttpAcpVoiceSidecarClient.java": (
                "package demo;\n"
                "import java.net.URI;\n"
                "import java.net.http.HttpClient;\n"
                "import java.net.http.HttpRequest;\n"
                "import java.net.http.HttpResponse;\n"
                "import org.springframework.beans.factory.annotation.Value;\n"
                "public class HttpAcpVoiceSidecarClient {\n"
                '    @Value("${acp.voice.sidecar-url}")\n'
                "    private String sidecarUrl;\n"
                "    private final HttpClient httpClient = HttpClient.newHttpClient();\n"
                "    public String transcribe() throws Exception {\n"
                "        var req = HttpRequest.newBuilder()\n"
                '            .uri(URI.create(sidecarUrl + "/transcribe"))\n'
                "            .POST(HttpRequest.BodyPublishers.noBody())\n"
                "            .build();\n"
                "        return httpClient.send(\n"
                "            req, HttpResponse.BodyHandlers.ofString()).body();\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    db_path = next((cache / "repos").glob("*/index.db"))
    with IndexStore(db_path) as store:
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "app/src/main/java/demo/HttpAcpVoiceSidecarClient.java",
                    "line": 16,
                    "raw_symbol": "java.net.http.HttpClient.send",
                    "language": "java",
                    "ref_kind": "call",
                }
            ]
        )
        graph = build_graph(store, repo)

    assert "svc:whisper" not in {s["id"] for s in graph["sidecars"]}
    assert not any(
        s["id"].startswith(("ext:host:", "ext:cfg:")) for s in graph["unlinked_external_sinks"]
    )

    health_ep = next(
        n
        for n in graph["nodes"]
        if n["kind"] == "entrypoint" and n["metadata"].get("route") == "/health"
    )
    transcribe_ep = next(
        n
        for n in graph["nodes"]
        if n["kind"] == "entrypoint" and n["metadata"].get("route") == "/transcribe"
    )
    client_node = next(
        n for n in graph["nodes"] if n["symbol"].endswith("HttpAcpVoiceSidecarClient.transcribe")
    )

    edges = {(e["source"], e["target"], e["kind"]) for e in graph["edges"]}
    assert ("file:compose.yaml", health_ep["id"], "http_request") in edges
    assert ("file:compose.yaml", transcribe_ep["id"], "http_request") in edges
    assert (client_node["id"], transcribe_ep["id"], "http_request") in edges


def test_polyglot_sidecar_compose_placeholder_url_path(tmp_path: Path) -> None:
    graph = _index_repo(
        tmp_path,
        {
            "compose.yaml": (
                "services:\n"
                "  app:\n"
                "    build: .\n"
                "    environment:\n"
                '      ACP_VOICE_SIDECAR_URL: "${ACP_VOICE_SIDECAR_URL:-http://whisper:8000/transcribe}"\n'
                "  whisper:\n"
                "    build:\n"
                "      context: ./whisper\n"
            ),
            "whisper/app.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                '@app.post("/transcribe")\n'
                "def transcribe():\n"
                '    return {"text": ""}\n'
                '@app.post("/other")\n'
                "def other():\n"
                '    return {"text": ""}\n'
            ),
        },
    )
    transcribe_ep = next(
        n
        for n in graph["nodes"]
        if n["kind"] == "entrypoint" and n["metadata"].get("route") == "/transcribe"
    )
    other_ep = next(
        n
        for n in graph["nodes"]
        if n["kind"] == "entrypoint" and n["metadata"].get("route") == "/other"
    )
    edges = {(e["source"], e["target"], e["kind"]) for e in graph["edges"]}
    assert ("file:compose.yaml", transcribe_ep["id"], "http_request") in edges
    assert ("file:compose.yaml", other_ep["id"], "http_request") not in edges
