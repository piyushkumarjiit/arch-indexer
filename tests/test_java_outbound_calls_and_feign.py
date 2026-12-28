# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-3b: Java resolved outbound HTTP calls and @FeignClient handling."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.config import RepoCachePaths
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore

_POM_XML = (
    "<project><modelVersion>4.0.0</modelVersion>"
    "<groupId>a</groupId><artifactId>a</artifactId><version>1</version></project>\n"
)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _index_and_graph(repo: Path, tmp_path: Path) -> tuple[dict, list[dict]]:
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        ep_rows = [
            dict(r)
            for r in store.conn.execute(
                "SELECT kind, name, method, route_or_trigger, file_path, symbol_fqname "
                "FROM entrypoints"
            ).fetchall()
        ]
        graph = build_graph(store, repo)
    return graph, ep_rows


def _http_edges(graph: dict) -> list[dict]:
    return [e for e in graph.get("edges", []) if e.get("kind") == "http_request"]


def test_feign_client_literal_url_emits_no_route_and_emits_host_sink(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "BillingClient.java",
        (
            "package a;\n"
            "import org.springframework.cloud.openfeign.FeignClient;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            '@FeignClient(name = "billing", url = "https://api.acmebilling.io")\n'
            "public interface BillingClient {\n"
            '  @GetMapping("/pay") String pay();\n'
            "}\n"
        ),
    )

    graph, ep_rows = _index_and_graph(repo, tmp_path)
    http_routes = [r for r in ep_rows if r["kind"] == "http"]
    assert http_routes == [], f"expected no incoming routes for @FeignClient, got {http_routes}"

    targets = {e["target"] for e in _http_edges(graph)}
    assert "ext:host:api.acmebilling.io" in targets, (
        f"expected ext:host:api.acmebilling.io in {targets}"
    )


def test_feign_client_property_or_missing_url_is_unknown_host(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "PropClient.java",
        (
            "package a;\n"
            "import org.springframework.cloud.openfeign.FeignClient;\n"
            "import org.springframework.web.bind.annotation.PostMapping;\n"
            '@FeignClient(name = "billing", url = "${billing.url}")\n'
            "public interface PropClient {\n"
            '  @PostMapping("/charge") String charge();\n'
            "}\n"
        ),
    )
    _write(
        repo / "src" / "main" / "java" / "a" / "NamedClient.java",
        (
            "package a;\n"
            "import org.springframework.cloud.openfeign.FeignClient;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            '@FeignClient(name = "inventory")\n'
            "public interface NamedClient {\n"
            '  @GetMapping("/stock") String stock();\n'
            "}\n"
        ),
    )

    graph, ep_rows = _index_and_graph(repo, tmp_path)
    assert [r for r in ep_rows if r["kind"] == "http"] == []

    edges = _http_edges(graph)
    by_source = {e["source"]: e["target"] for e in edges}
    assert any(
        src.endswith("PropClient.charge") and tgt == "ext:http" for src, tgt in by_source.items()
    ), f"expected unknown-host ext:http for PropClient.charge, got {edges}"
    assert any(
        src.endswith("NamedClient.stock") and tgt == "ext:http" for src, tgt in by_source.items()
    ), f"expected unknown-host ext:http for NamedClient.stock, got {edges}"
    assert not any("ext:host:" in str(e["target"]) for e in edges), (
        f"must not guess a host from Feign name/property, got {edges}"
    )


def test_project_class_named_rest_template_is_not_outside_call(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "RestTemplate.java",
        (
            "package a;\n"
            "public class RestTemplate {\n"
            "  public String getForObject(String url, Class<String> cls) {\n"
            '    return "local:" + url;\n'
            "  }\n"
            "}\n"
        ),
    )
    _write(
        repo / "src" / "main" / "java" / "a" / "Billing.java",
        (
            "package a;\n"
            "public class Billing {\n"
            "  public String pay() {\n"
            "    RestTemplate t = new RestTemplate();\n"
            '    return t.getForObject("https://api.acmebilling.io/pay", String.class);\n'
            "  }\n"
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    assert _http_edges(graph) == [], (
        f"local class named RestTemplate must not produce outside call, got {_http_edges(graph)}"
    )


def test_controller_beside_feign_client_keeps_its_routes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "BillingClient.java",
        (
            "package a;\n"
            "import org.springframework.cloud.openfeign.FeignClient;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            '@FeignClient(name = "billing", url = "https://api.acmebilling.io")\n'
            "public interface BillingClient {\n"
            '  @GetMapping("/pay") String pay();\n'
            "}\n"
        ),
    )
    _write(
        repo / "src" / "main" / "java" / "a" / "BillingController.java",
        (
            "package a;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            "import org.springframework.web.bind.annotation.RestController;\n"
            "@RestController\n"
            "public class BillingController implements BillingClient {\n"
            "  @Override\n"
            '  @GetMapping("/pay")\n'
            '  public String pay() { return "ok"; }\n'
            "}\n"
        ),
    )

    graph, ep_rows = _index_and_graph(repo, tmp_path)
    http_routes = [
        (r["symbol_fqname"], r["route_or_trigger"]) for r in ep_rows if r["kind"] == "http"
    ]
    assert http_routes == [("a.BillingController.pay", "/pay")], (
        f"expected only BillingController.pay route, got {http_routes}"
    )

    targets = {e["target"] for e in _http_edges(graph)}
    assert "ext:host:api.acmebilling.io" in targets


def test_calls_in_test_folders_are_not_counted(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "App.java",
        'package a;\npublic class App {\n  public String ping() { return "ok"; }\n}\n',
    )
    _write(
        repo / "src" / "test" / "java" / "a" / "BillingTest.java",
        (
            "package a;\n"
            "import org.springframework.web.client.RestTemplate;\n"
            "import java.net.http.HttpClient;\n"
            "public class BillingTest {\n"
            "  public void testPay() {\n"
            "    RestTemplate t = new RestTemplate();\n"
            '    t.getForObject("https://api.acmebilling.io/pay", String.class);\n'
            "  }\n"
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    assert _http_edges(graph) == [], (
        f"calls in test folders must not be counted, got {_http_edges(graph)}"
    )


def test_java_rest_template_webclient_restclient_httpclient_calls(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "RestTemplateBilling.java",
        (
            "package a;\n"
            "import org.springframework.web.client.RestTemplate;\n"
            "public class RestTemplateBilling {\n"
            "  private final RestTemplate rest;\n"
            "  public RestTemplateBilling(RestTemplate rest) { this.rest = rest; }\n"
            "  public String pay() {\n"
            '    return rest.getForObject("https://resttemplate.example.com/pay", String.class);\n'
            "  }\n"
            "}\n"
        ),
    )
    _write(
        repo / "src" / "main" / "java" / "a" / "WebClientBuilderBilling.java",
        (
            "package a;\n"
            "import org.springframework.web.reactive.function.client.WebClient;\n"
            "public class WebClientBuilderBilling {\n"
            "  private final WebClient.Builder builder;\n"
            "  public WebClientBuilderBilling(WebClient.Builder builder) {\n"
            "    this.builder = builder;\n"
            "  }\n"
            "  public Object pay() {\n"
            '    return builder.build().get().uri("https://webclient.example.com/pay")'
            ".retrieve().bodyToMono(String.class);\n"
            "  }\n"
            "}\n"
        ),
    )
    _write(
        repo / "src" / "main" / "java" / "a" / "RestClientBilling.java",
        (
            "package a;\n"
            "import org.springframework.web.client.RestClient;\n"
            "public class RestClientBilling {\n"
            '  private static final String BASE = "https://restclient.example.com";\n'
            "  private final RestClient rest;\n"
            "  public RestClientBilling(RestClient rest) { this.rest = rest; }\n"
            "  public String pay() {\n"
            '    return rest.get().uri(BASE + "/pay").retrieve().body(String.class);\n'
            "  }\n"
            "}\n"
        ),
    )
    _write(
        repo / "src" / "main" / "java" / "a" / "JdkHttpBilling.java",
        (
            "package a;\n"
            "import java.net.URI;\n"
            "import java.net.http.HttpClient;\n"
            "import java.net.http.HttpRequest;\n"
            "import java.net.http.HttpResponse;\n"
            "public class JdkHttpBilling {\n"
            "  public String pay() throws Exception {\n"
            "    HttpClient client = HttpClient.newHttpClient();\n"
            '    HttpRequest req = HttpRequest.newBuilder(URI.create("https://jdkhttp.example.com/pay")).build();\n'
            "    return client.send(req, HttpResponse.BodyHandlers.ofString()).body();\n"
            "  }\n"
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    targets = {e["target"] for e in _http_edges(graph)}
    for host in (
        "resttemplate.example.com",
        "webclient.example.com",
        "restclient.example.com",
        "jdkhttp.example.com",
    ):
        assert f"ext:host:{host}" in targets, f"missing ext:host:{host} in {targets}"


def test_java_constructor_only_kafka_producer_emits_no_edge(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "Cfg.java",
        (
            "package a;\n"
            "import org.apache.kafka.clients.producer.KafkaProducer;\n"
            "public class Cfg {\n"
            "  public KafkaProducer<String, String> producer() {\n"
            "    return new KafkaProducer<>(null);\n"
            "  }\n"
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    publishes = [e for e in graph.get("edges", []) if e.get("kind") == "publishes"]
    assert publishes == [], (
        f"constructor-only new KafkaProducer<>() must emit no publishes edge, got {publishes}"
    )


def test_feign_client_with_preceding_annotation_preserves_literal_host(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "BillingClient.java",
        (
            "package a;\n"
            "import org.springframework.cloud.openfeign.FeignClient;\n"
            "import org.springframework.validation.annotation.Validated;\n"
            "import org.springframework.web.bind.annotation.GetMapping;\n"
            "@Validated\n"
            '@FeignClient(name = "billing", url = "https://api.acmebilling.io")\n'
            "public interface BillingClient {\n"
            '  @GetMapping("/pay") String pay();\n'
            "}\n"
        ),
    )

    graph, ep_rows = _index_and_graph(repo, tmp_path)
    assert [r for r in ep_rows if r["kind"] == "http"] == []
    targets = {e["target"] for e in _http_edges(graph)}
    assert "ext:host:api.acmebilling.io" in targets, (
        f"expected ext:host:api.acmebilling.io when @FeignClient follows @Validated, got {targets}"
    )
    assert "ext:http" not in targets, f"unexpected unknown-host ext:http in {targets}"


def test_java_client_factories_emit_no_store_edge_but_real_calls_do(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "Cfg.java",
        (
            "package a;\n"
            "import com.mongodb.client.MongoClient;\n"
            "import com.mongodb.client.MongoClients;\n"
            "import software.amazon.awssdk.services.s3.S3Client;\n"
            "public class Cfg {\n"
            "  private S3Client client;\n"
            "  public S3Client s3() { return S3Client.builder().build(); }\n"
            "  public S3Client plain() { return S3Client.create(); }\n"
            "  public MongoClient mongo() {\n"
            '    return MongoClients.create("mongodb://x");\n'
            "  }\n"
            "  public Object read(Object request) { return client.getObject(request); }\n"
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    edges = {
        (str(e["source"]).rsplit(".", 1)[-1], e["target"])
        for e in graph.get("edges", [])
        if e.get("kind") in ("reads", "writes", "publishes")
    }
    assert edges == {("read", "ds:s3")}, edges


def test_java_llm_create_calls_stay_requests(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "Ai.java",
        (
            "package a;\n"
            "import com.anthropic.services.blocking.MessageService;\n"
            "import com.openai.services.blocking.chat.ChatCompletionService;\n"
            "public class Ai {\n"
            "  private MessageService messages;\n"
            "  private ChatCompletionService chat;\n"
            "  public Object ask(Object p) { return messages.create(p); }\n"
            "  public Object gpt(Object p) { return chat.create(p); }\n"
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    edges = {(str(e["source"]).rsplit(".", 1)[-1], e["target"]) for e in _http_edges(graph)}
    assert edges == {("ask", "ext:anthropic"), ("gpt", "ext:openai")}, edges


def test_java_llm_clients_built_from_env_are_not_requests(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "AiConfig.java",
        (
            "package a;\n"
            "import com.anthropic.client.okhttp.AnthropicOkHttpClient;\n"
            "import com.openai.client.okhttp.OpenAIOkHttpClient;\n"
            "import com.openai.services.blocking.chat.ChatCompletionService;\n"
            "public class AiConfig {\n"
            "  private ChatCompletionService chat;\n"
            "  public Object openAi() { return OpenAIOkHttpClient.fromEnv(); }\n"
            "  public Object claude() { return AnthropicOkHttpClient.fromEnv(); }\n"
            "  public Object gpt(Object p) { return chat.create(p); }\n"
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    edges = {(str(e["source"]).rsplit(".", 1)[-1], e["target"]) for e in _http_edges(graph)}
    assert edges == {("gpt", "ext:openai")}, edges


def test_java_static_setup_calls_are_not_requests(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "Cfg.java",
        (
            "package a;\n"
            "import dev.langchain4j.model.chat.ChatLanguageModel;\n"
            "import dev.langchain4j.service.AiServices;\n"
            "import java.nio.file.Files;\n"
            "import java.sql.DriverManager;\n"
            "import org.springframework.security.oauth2.client.registration.ClientRegistration;\n"
            "import software.amazon.awssdk.services.s3.S3Client;\n"
            "public class Cfg {\n"
            "  private static final S3Client CLIENT = S3Client.create();\n"
            "  public Object ai(ChatLanguageModel m) {\n"
            "    return AiServices.create(Assistant.class, m);\n"
            "  }\n"
            "  public Object login() {\n"
            '    return ClientRegistration.withRegistrationId("x").clientId("c").build();\n'
            "  }\n"
            '  public Object ask(ChatLanguageModel model) { return model.generate("hi"); }\n'
            "  public Object read(Object request) { return CLIENT.getObject(request); }\n"
            '  public Object db() { return DriverManager.getConnection("jdbc:x"); }\n'
            "  public Object file(Object path) { return Files.readString(path); }\n"
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    edges = {
        (str(e["source"]).rsplit(".", 1)[-1], e["target"])
        for e in graph.get("edges", [])
        if str(e["target"]).startswith(("ext:", "ds:"))
    }
    assert edges == {
        ("ask", "ext:langchain4j"),
        ("read", "ds:s3"),
        ("db", "ds:jdbc"),
        ("file", "ds:filesystem"),
    }, edges


def test_java_requests_sent_by_static_methods_are_kept(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "pom.xml", _POM_XML)
    _write(
        repo / "src" / "main" / "java" / "a" / "Shop.java",
        (
            "package a;\n"
            "import com.stripe.model.Charge;\n"
            "import javax.mail.Transport;\n"
            "public class Shop {\n"
            "  public void mail(Object m) { Transport.send(m); }\n"
            "  public Object pay(Object p) { return Charge.create(p); }\n"
            "}\n"
        ),
    )

    graph, _ = _index_and_graph(repo, tmp_path)
    edges = {
        (str(e["source"]).rsplit(".", 1)[-1], e["target"])
        for e in graph.get("edges", [])
        if str(e["target"]).startswith("ext:")
    }
    assert edges == {("mail", "ext:smtp"), ("pay", "ext:stripe")}, edges
