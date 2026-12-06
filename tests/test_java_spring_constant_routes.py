"""Spring @RequestMapping / *Mapping constant route resolution tests."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.java_plugin import JavaPlugin


def _index_java_files(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    paths: list[Path] = []
    for rel, content in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        paths.append(path)
    unit = IndexUnit(
        unit_id="java:root",
        name="root",
        language="java",
        root_dir=tmp_path,
        files=paths,
    )
    return [e for e in JavaPlugin().index_unit_tier2(unit).entrypoints if e["kind"] == "http"]


def test_imported_interface_constant_on_class_request_mapping(tmp_path: Path):
    eps = _index_java_files(
        tmp_path,
        {
            "src/main/java/com/example/constants/ApiConstants.java": """
package com.example.constants;

public interface ApiConstants {
    String BASE = "/backoffice";
    String ORDERS_URL = BASE + "/orders";
}
""",
            "src/main/java/com/example/web/OrdersController.java": """
package com.example.web;

import com.example.constants.ApiConstants;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(ApiConstants.ORDERS_URL)
public class OrdersController {
    @PostMapping
    public void createOrder() {}
}
""",
        },
    )
    assert [(e["method"], e["route_or_trigger"]) for e in eps] == [("POST", "/backoffice/orders")]


def test_nested_class_constant_with_method_subpath(tmp_path: Path):
    eps = _index_java_files(
        tmp_path,
        {
            "src/main/java/com/example/constants/Constants.java": """
package com.example.constants;

public final class Constants {
    public static final class Api {
        public static final String ITEMS_URL = "/backoffice/items";
    }
}
""",
            "src/main/java/com/example/web/ItemsController.java": """
package com.example.web;

import com.example.constants.Constants;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(Constants.Api.ITEMS_URL)
public class ItemsController {
    @GetMapping("/{id}")
    public void getItem() {}
}
""",
        },
    )
    assert [(e["method"], e["route_or_trigger"]) for e in eps] == [
        ("GET", "/backoffice/items/{id}")
    ]


def test_concatenation_and_static_import_and_same_class_constant(tmp_path: Path):
    eps = _index_java_files(
        tmp_path,
        {
            "src/main/java/com/example/constants/ApiConstants.java": """
package com.example.constants;

public final class ApiConstants {
    public static final String BASE = "/backoffice/orders";
    public static final String EXPORT_URL = "/backoffice/export";
}
""",
            "src/main/java/com/example/web/SummaryController.java": """
package com.example.web;

import com.example.constants.ApiConstants;
import static com.example.constants.ApiConstants.EXPORT_URL;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SummaryController {
    private static final String LOCAL_SUFFIX = "/health";

    @GetMapping(ApiConstants.BASE + "/summary")
    public void summary() {}

    @RequestMapping(value = EXPORT_URL, method = RequestMethod.POST)
    public void exportData() {}

    @PutMapping("/internal" + LOCAL_SUFFIX)
    public void checkLocal() {}
}
""",
        },
    )
    routes = {(e["name"], e["method"], e["route_or_trigger"]) for e in eps}
    assert routes == {
        ("summary", "GET", "/backoffice/orders/summary"),
        ("exportData", "POST", "/backoffice/export"),
        ("checkLocal", "PUT", "/internal/health"),
    }


def test_unresolved_external_constant_falls_back_gracefully(tmp_path: Path):
    eps = _index_java_files(
        tmp_path,
        {
            "src/main/java/com/example/web/ExternalController.java": """
package com.example.web;

import com.thirdparty.ExternalLib;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(ExternalLib.UNKNOWN)
public class ExternalController {
    @GetMapping
    public void index() {}

    @GetMapping(ExternalLib.UNKNOWN + "/sub")
    public void sub() {}
}
""",
        },
    )
    assert [(e["name"], e["method"], e["route_or_trigger"]) for e in eps] == [
        ("index", "GET", "/"),
        ("sub", "GET", "/"),
    ]


def test_explicit_import_precedence_and_no_external_hijack(tmp_path: Path):
    eps = _index_java_files(
        tmp_path,
        {
            "src/main/java/com/example/constants/ApiConstants.java": """
package com.example.constants;

public final class ApiConstants {
    public static final String ORDERS_URL = "/imported/orders";
}
""",
            "src/main/java/com/example/web/ApiConstants.java": """
package com.example.web;

public final class ApiConstants {
    public static final String ORDERS_URL = "/same-pkg/orders";
    public static final String UNKNOWN = "/same-pkg/unknown";
}
""",
            "src/main/java/com/example/other/OtherConstants.java": """
package com.example.other;

public final class OtherConstants {
    public static final String ONLY_EXTERNAL = "/other/leak";
}
""",
            "src/main/java/com/example/web/OrdersController.java": """
package com.example.web;

import com.example.constants.ApiConstants;
import com.thirdparty.*;
import static com.thirdparty.ExternalLib.UNKNOWN;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrdersController {
    @RequestMapping(value = ApiConstants.ORDERS_URL, params = "path='v1'")
    public void listOrders() {}

    @GetMapping(UNKNOWN)
    public void staticExternal() {}

    @GetMapping(ExternalLib.ONLY_EXTERNAL)
    public void wildcardExternal() {}
}
""",
        },
    )
    assert {(e["name"], e["method"], e["route_or_trigger"]) for e in eps} == {
        ("listOrders", "ALL", "/imported/orders"),
        ("staticExternal", "GET", "/"),
        ("wildcardExternal", "GET", "/"),
    }


def test_record_constant_resolved(tmp_path: Path):
    eps = _index_java_files(
        tmp_path,
        {
            "src/main/java/com/example/web/RecordRoutes.java": """
package com.example.web;

public record RecordRoutes(String id) {
    public static final String BASE = "/records";
}
""",
            "src/main/java/com/example/web/RecordController.java": """
package com.example.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class RecordController {
    @GetMapping(RecordRoutes.BASE + "/list")
    public void list() {}
}
""",
        },
    )
    assert [(e["name"], e["method"], e["route_or_trigger"]) for e in eps] == [
        ("list", "GET", "/records/list")
    ]
