"""Tests for PR-W4-7b: Java method_reference, per-class fields, chained calls, and var/lambda."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.config import RepoCachePaths
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.java_plugin import JavaPlugin
from arch_indexer.reach import query_reach
from arch_indexer.store import IndexStore


def _index_java_unit(tmp_path: Path, files: dict[str, str]):
    paths: list[Path] = []
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        paths.append(p)
    unit = IndexUnit(
        unit_id="java:root",
        name="root",
        language="java",
        root_dir=tmp_path,
        files=paths,
    )
    return JavaPlugin().index_unit_tier2(unit)


def _call_fqnames(result) -> set[str]:
    return {r["symbol_fqname"] for r in result.references if r["ref_kind"] == "call"}


def test_method_reference_field_repo_emits_call_edge(tmp_path: Path):
    res = _index_java_unit(
        tmp_path,
        {
            "src/main/java/com/acme/PetType.java": "package com.acme;\npublic class PetType {}\n",
            "src/main/java/com/acme/PetRepository.java": (
                "package com.acme;\n"
                "public interface PetRepository {\n"
                "    PetType findPetTypeById(int id);\n"
                "}\n"
            ),
            "src/main/java/com/acme/PetController.java": (
                "package com.acme;\n"
                "import java.util.List;\n"
                "import java.util.Optional;\n"
                "public class PetController {\n"
                "    private final PetRepository petRepository;\n"
                "    public PetController(PetRepository petRepository) {\n"
                "        this.petRepository = petRepository;\n"
                "    }\n"
                "    public List<PetType> mapTypes(List<Integer> list) {\n"
                "        return list.stream().map(petRepository::findPetTypeById).toList();\n"
                "    }\n"
                "    public Optional<PetType> optType(Optional<Integer> opt) {\n"
                "        return opt.map(this.petRepository::findPetTypeById);\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    calls = _call_fqnames(res)
    assert "com.acme.PetRepository.findPetTypeById" in calls


def test_method_reference_this_and_static_class(tmp_path: Path):
    res = _index_java_unit(
        tmp_path,
        {
            "src/main/java/com/acme/util/StringHelper.java": (
                "package com.acme.util;\n"
                "public class StringHelper {\n"
                "    public static String staticHelper(String s) { return s.trim(); }\n"
                "}\n"
            ),
            "src/main/java/com/acme/SamePkgHelper.java": (
                "package com.acme;\n"
                "public class SamePkgHelper {\n"
                "    public static String clean(String s) { return s; }\n"
                "}\n"
            ),
            "src/main/java/com/acme/OwnerController.java": (
                "package com.acme;\n"
                "import com.acme.util.StringHelper;\n"
                "import java.util.List;\n"
                "public class OwnerController {\n"
                "    private String helper(String s) { return s; }\n"
                "    public List<String> run(List<String> items) {\n"
                "        items.stream().map(this::helper).toList();\n"
                "        items.stream().map(SamePkgHelper::clean).toList();\n"
                "        return items.stream().map(StringHelper::staticHelper).toList();\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    calls = _call_fqnames(res)
    assert "com.acme.OwnerController.helper" in calls
    assert "com.acme.util.StringHelper.staticHelper" in calls
    assert "com.acme.SamePkgHelper.clean" in calls


def test_per_class_field_types_scoping_no_collision(tmp_path: Path):
    res = _index_java_unit(
        tmp_path,
        {
            "src/main/java/com/acme/PetRepo.java": (
                "package com.acme;\npublic class PetRepo { public void findPet() {} }\n"
            ),
            "src/main/java/com/acme/VetRepo.java": (
                "package com.acme;\npublic class VetRepo { public void findVet() {} }\n"
            ),
            "src/main/java/com/acme/MultiHandler.java": (
                "package com.acme;\n"
                "import java.util.List;\n"
                "public class MultiHandler {\n"
                "    private PetRepo repo;\n"
                "    public static class InnerHandler {\n"
                "        private VetRepo repo;\n"
                "        public void handleVet() {\n"
                "            repo.findVet();\n"
                "        }\n"
                "    }\n"
                "    public void handlePet(List<String> items) {\n"
                "        repo.findPet();\n"
                "        items.forEach(x -> repo.findPet());\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    calls = _call_fqnames(res)
    assert "com.acme.PetRepo.findPet" in calls
    assert "com.acme.VetRepo.findVet" in calls
    assert "com.acme.VetRepo.findPet" not in calls
    assert "com.acme.PetRepo.findVet" not in calls


def test_var_local_inference_new_and_method_return_type(tmp_path: Path):
    res = _index_java_unit(
        tmp_path,
        {
            "src/main/java/com/acme/OrderService.java": (
                "package com.acme;\npublic class OrderService { public void save() {} }\n"
            ),
            "src/main/java/com/acme/Pet.java": (
                'package com.acme;\npublic class Pet { public String getName() { return "x"; } }\n'
            ),
            "src/main/java/com/acme/PetRepo.java": (
                "package com.acme;\npublic interface PetRepo { Pet findById(int id); }\n"
            ),
            "src/main/java/com/acme/OrderController.java": (
                "package com.acme;\n"
                "public class OrderController {\n"
                "    private PetRepo petRepo;\n"
                "    public void create() {\n"
                "        var svc = new OrderService();\n"
                "        svc.save();\n"
                "        var pet = petRepo.findById(1);\n"
                "        pet.getName();\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    calls = _call_fqnames(res)
    assert "com.acme.OrderService.save" in calls
    assert "com.acme.Pet.getName" in calls


def test_chained_receiver_call_and_inferred_lambda_param(tmp_path: Path):
    res = _index_java_unit(
        tmp_path,
        {
            "src/main/java/com/acme/RunnerService.java": (
                "package com.acme;\npublic class RunnerService { public void run() {} }\n"
            ),
            "src/main/java/com/acme/AppContext.java": (
                "package com.acme;\n"
                "public class AppContext {\n"
                "    public RunnerService getService() { return new RunnerService(); }\n"
                "}\n"
            ),
            "src/main/java/com/acme/Order.java": (
                "package com.acme;\npublic class Order { public int getTotal() { return 1; } }\n"
            ),
            "src/main/java/com/acme/OrderRepo.java": (
                "package com.acme;\n"
                "import java.util.Optional;\n"
                "public interface OrderRepo { Optional<Order> findById(int id); }\n"
            ),
            "src/main/java/com/acme/RunnerController.java": (
                "package com.acme;\n"
                "import java.util.List;\n"
                "public class RunnerController {\n"
                "    private AppContext ctx;\n"
                "    private OrderRepo orderRepo;\n"
                "    public void execute(List<Order> orders) {\n"
                "        ctx.getService().run();\n"
                "        orders.stream().map(o -> o.getTotal()).toList();\n"
                "        orderRepo.findById(1).map(o -> o.getTotal());\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    calls = _call_fqnames(res)
    assert "com.acme.RunnerService.run" in calls
    assert "com.acme.Order.getTotal" in calls


def test_vertx_method_reference_reach_chain(tmp_path: Path):
    repo = tmp_path / "repo"
    files = {
        "pom.xml": (
            "<project><modelVersion>4.0.0</modelVersion>"
            "<groupId>com.acme</groupId><artifactId>demo</artifactId>"
            "<version>1.0</version></project>\n"
        ),
        "src/main/java/com/acme/FileService.java": (
            "package com.acme;\npublic class FileService {\n    public void download() {}\n}\n"
        ),
        "src/main/java/com/acme/FileVerticle.java": (
            "package com.acme;\n"
            "import io.vertx.ext.web.Router;\n"
            "import io.vertx.ext.web.RoutingContext;\n"
            "public class FileVerticle {\n"
            "    private final FileService service;\n"
            "    public FileVerticle(FileService service) { this.service = service; }\n"
            "    public void mount(Router router) {\n"
            '        router.get("/f").handler(this::handle);\n'
            "    }\n"
            "    private void handle(RoutingContext ctx) {\n"
            "        java.util.Optional.of(ctx).map(this::forward);\n"
            "    }\n"
            "    private RoutingContext forward(RoutingContext ctx) {\n"
            "        service.download();\n"
            "        return ctx;\n"
            "    }\n"
            "}\n"
        ),
    }
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    docs_dir = tmp_path / "docs"
    cache_dir = tmp_path / "cache"
    rc = main(
        [
            "index",
            str(repo),
            "--offline",
            "--force-full",
            "--docs-dir",
            str(docs_dir),
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc in (0, 2)

    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    store = IndexStore(paths.index_db)
    reach = query_reach(store.conn, "com.acme.FileService.download")
    routes = {c["entrypoint"]["route_or_trigger"] for c in reach["chains"]}
    assert any("/f" in r for r in routes)


def test_unknown_receiver_method_reference_does_not_fabricate_known_fqname(tmp_path: Path):
    res = _index_java_unit(
        tmp_path,
        {
            "src/main/java/com/acme/KnownService.java": (
                "package com.acme;\npublic class KnownService { public void doWork() {} }\n"
            ),
            "src/main/java/com/acme/Caller.java": (
                "package com.acme;\n"
                "import java.util.List;\n"
                "public class Caller {\n"
                "    public void run(List<String> items) {\n"
                "        items.stream().map(unknownVar::doWork).toList();\n"
                "        items.stream().map(KnownService::new).toList();\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    calls = _call_fqnames(res)
    assert "com.acme.KnownService.doWork" not in calls
    assert "com.acme.KnownService.new" not in calls


def test_shadowed_non_generic_inner_field_does_not_leak_outer_elem_type(tmp_path: Path):
    res = _index_java_unit(
        tmp_path,
        {
            "src/main/java/com/acme/Order.java": (
                "package com.acme;\npublic class Order { public void findVet() {} }\n"
            ),
            "src/main/java/com/acme/VetRepo.java": (
                "package com.acme;\n"
                "import java.util.function.Consumer;\n"
                "public class VetRepo { public void forEach(Consumer<VetRepo> cb) {} }\n"
            ),
            "src/main/java/com/acme/Outer.java": (
                "package com.acme;\n"
                "import java.util.List;\n"
                "public class Outer {\n"
                "    private List<Order> repo;\n"
                "    public class Inner {\n"
                "        private VetRepo repo;\n"
                "        public void run() {\n"
                "            repo.forEach(x -> x.findVet());\n"
                "            this.repo.forEach(y -> y.findVet());\n"
                "        }\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    calls = _call_fqnames(res)
    assert "com.acme.VetRepo.forEach" in calls
    assert "com.acme.Order.findVet" not in calls
