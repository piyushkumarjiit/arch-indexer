"""Outside-call probes: five shapes x six languages.

P[name] = (files, calling file, want kind, want host or None)
"""

from __future__ import annotations

P: dict[str, tuple[dict[str, str], str, str, str | None]] = {}
U = "https://api.acmebilling.io"
H = "ext:host:api.acmebilling.io"

# --- Python
py = {"requirements.txt": "requests\nhttpx\n"}
P["py-direct"] = (
    {**py, "a.py": f"import requests\ndef pay():\n    return requests.post('{U}/pay')\n"},
    "a.py",
    "http",
    H,
)
P["py-injected"] = (
    {
        **py,
        "a.py": (
            f"import httpx\nclass Billing:\n    def __init__(self, client: httpx.Client):\n"
            f"        self.client = client\n    def pay(self):\n"
            f"        return self.client.post('{U}/pay')\n"
        ),
    },
    "a.py",
    "http",
    H,
)
P["py-constant"] = (
    {
        **py,
        "a.py": (
            f"import requests\nBASE = '{U}'\ndef pay(id):\n"
            f"    return requests.post(f'{{BASE}}/pay/{{id}}')\n"
        ),
    },
    "a.py",
    "http",
    H,
)
P["py-wrapper"] = (
    {
        **py,
        "app/__init__.py": "",
        "app/net.py": (
            "import requests\ndef send(method, url, **kw):\n"
            "    return requests.request(method, url, **kw)\n"
        ),
        "app/a.py": f"from app.net import send\ndef pay():\n    return send('POST', '{U}/pay')\n",
    },
    "app/a.py",
    "http",
    H,
)
P["py-config"] = (
    {
        **py,
        "conf.py": f"import os\nBILLING_URL = os.environ.get('BILLING_URL', '{U}')\n",
        "a.py": (
            "import requests\nfrom conf import BILLING_URL\ndef pay():\n"
            "    return requests.post(BILLING_URL + '/pay')\n"
        ),
    },
    "a.py",
    "http",
    H,
)

# --- TypeScript
ts = {"package.json": '{"name":"a","dependencies":{"axios":"1","@nestjs/axios":"3"}}'}
P["ts-direct"] = (
    {
        **ts,
        "a.ts": (
            f"export async function pay() {{ return fetch('{U}/pay', {{ method: 'POST' }}) }}\n"
        ),
    },
    "a.ts",
    "http",
    H,
)
P["ts-injected"] = (
    {
        **ts,
        "a.ts": (
            f"import {{ Injectable }} from '@nestjs/common'\n"
            f"import {{ HttpService }} from '@nestjs/axios'\n@Injectable()\n"
            f"export class Billing {{\n  constructor(private readonly http: HttpService) {{}}\n"
            f"  pay() {{ return this.http.post('{U}/pay') }}\n}}\n"
        ),
    },
    "a.ts",
    "http",
    H,
)
P["ts-constant"] = (
    {
        **ts,
        "a.ts": (
            f"import axios from 'axios'\nconst BASE = '{U}'\n"
            f"export const pay = (id: string) => axios.post(`${{BASE}}/pay/${{id}}`)\n"
        ),
    },
    "a.ts",
    "http",
    H,
)
P["ts-instance"] = (
    {
        **ts,
        "net.ts": (
            f"import axios from 'axios'\nexport const api = axios.create({{ baseURL: '{U}' }})\n"
        ),
        "a.ts": "import { api } from './net'\nexport const pay = () => api.post('/pay')\n",
    },
    "a.ts",
    "http",
    H,
)
P["ts-wrapper"] = (
    {
        **ts,
        "net.ts": (
            "export async function send(url: string, body?: unknown) { return "
            "fetch(url, { method: 'POST', body: JSON.stringify(body) }) }\n"
        ),
        "a.ts": (
            f"import {{ send }} from './net'\n"
            f"export async function pay() {{ return send('{U}/pay') }}\n"
        ),
    },
    "a.ts",
    "http",
    H,
)

# --- Go
gm = {"go.mod": "module example.com/a\n\ngo 1.22\n"}
P["go-direct"] = (
    {
        **gm,
        "a.go": (
            f'package a\n\nimport "net/http"\n\nfunc Pay() (*http.Response, error) {{\n'
            f'\treturn http.Get("{U}/pay")\n}}\n'
        ),
    },
    "a.go",
    "http",
    H,
)
P["go-injected"] = (
    {
        **gm,
        "a.go": (
            f'package a\n\nimport "net/http"\n\ntype Billing struct {{\n\tclient *http.Client\n'
            f"}}\n\nfunc (b *Billing) Pay() (*http.Response, error) {{\n"
            f'\treq, _ := http.NewRequest("POST", "{U}/pay", nil)\n\treturn b.client.Do(req)\n'
            f"}}\n"
        ),
    },
    "a.go",
    "http",
    H,
)
P["go-constant"] = (
    {
        **gm,
        "a.go": (
            f'package a\n\nimport "net/http"\n\nconst base = "{U}"\n\n'
            f"func Pay(id string) (*http.Response, error) {{\n"
            f'\treturn http.Get(base + "/pay/" + id)\n}}\n'
        ),
    },
    "a.go",
    "http",
    H,
)
P["go-wrapper"] = (
    {
        **gm,
        "net/net.go": (
            'package net\n\nimport "net/http"\n\n'
            "func Send(url string) (*http.Response, error) {\n"
            "\treturn http.Get(url)\n}\n"
        ),
        "a.go": (
            f'package a\n\nimport "example.com/a/net"\n\nfunc Pay() error {{\n'
            f'\t_, err := net.Send("{U}/pay")\n\treturn err\n}}\n'
        ),
    },
    "a.go",
    "http",
    H,
)

# --- Java
pom = {
    "pom.xml": (
        "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId>"
        "<artifactId>a</artifactId><version>1</version></project>"
    )
}
J = "src/main/java/a/Billing.java"
P["java-direct"] = (
    {
        **pom,
        J: (
            f"package a;\nimport org.springframework.web.client.RestTemplate;\n"
            f"public class Billing {{\n  public String pay() {{\n"
            f"    RestTemplate t = new RestTemplate();\n"
            f'    return t.getForObject("{U}/pay", String.class);\n  }}\n}}\n'
        ),
    },
    J,
    "http",
    H,
)
P["java-injected"] = (
    {
        **pom,
        J: (
            f"package a;\nimport org.springframework.web.client.RestTemplate;\n"
            f"public class Billing {{\n  private final RestTemplate rest;\n"
            f"  public Billing(RestTemplate rest) {{ this.rest = rest; }}\n"
            f'  public String pay() {{ return rest.getForObject("{U}/pay", String.class); }}\n'
            f"}}\n"
        ),
    },
    J,
    "http",
    H,
)
P["java-builder"] = (
    {
        **pom,
        J: (
            f"package a;\nimport "
            f"org.springframework.web.reactive.function.client.WebClient;\npublic "
            f"class Billing "
            f"{{\n  private final WebClient.Builder builder;\n"
            f"  public Billing(WebClient.Builder builder) {{ this.builder = builder; }}\n"
            f'  public Object pay() {{ return builder.build().get().uri("{U}/pay")'
            f".retrieve().bodyToMono(String.class); }}\n}}\n"
        ),
    },
    J,
    "http",
    H,
)
P["java-constant"] = (
    {
        **pom,
        J: (
            f"package a;\nimport org.springframework.web.client.RestClient;\n"
            f"public class Billing "
            f'{{\n  private static final String BASE = "{U}";\n'
            f"  private final RestClient rest;\n"
            f"  public Billing(RestClient rest) {{ this.rest = rest; }}\n"
            f'  public String pay() {{ return rest.get().uri(BASE + "/pay")'
            f".retrieve().body(String.class); }}\n}}\n"
        ),
    },
    J,
    "http",
    H,
)
P["java-feign"] = (
    {
        **pom,
        J: (
            f"package a;\nimport org.springframework.cloud.openfeign.FeignClient;\n"
            f"import org.springframework.web.bind.annotation.GetMapping;\n"
            f'@FeignClient(name = "billing", url = "{U}")\npublic interface Billing {{\n'
            f'  @GetMapping("/pay") String pay();\n}}\n'
        ),
    },
    J,
    "http",
    H,
)

# --- C#
cs = {
    "a.csproj": (
        "<Project "
        'Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>'
    )
}


def c(body: str, using: str = "using System.Net.Http;\n") -> str:
    return f"{using}namespace A;\npublic class Billing {{\n{body}\n}}\n"


P["cs-direct"] = (
    {
        **cs,
        "Billing.cs": c(
            f"  public async Task<string> Pay() {{\n    var client = new HttpClient();\n"
            f'    return await client.GetStringAsync("{U}/pay");\n  }}'
        ),
    },
    "Billing.cs",
    "http",
    H,
)
P["cs-injected"] = (
    {
        **cs,
        "Billing.cs": c(
            f"  private readonly HttpClient _http;\n"
            f"  public Billing(HttpClient http) {{ _http = http; }}\n"
            f'  public Task<string> Pay() => _http.GetStringAsync("{U}/pay");'
        ),
    },
    "Billing.cs",
    "http",
    H,
)
P["cs-implicit-using"] = (
    {
        **cs,
        "Billing.cs": c(
            (
                f"  private static readonly HttpClient client = new HttpClient();\n"
                f'  public Task<string> Pay() => client.GetStringAsync("{U}/pay");'
            ),
            "",
        ),
    },
    "Billing.cs",
    "http",
    H,
)
P["cs-factory"] = (
    {
        **cs,
        "Billing.cs": c(
            f"  private readonly IHttpClientFactory _f;\n  public "
            f"Billing(IHttpClientFactory f) {{ _f = f; }}\n  public Task<string> "
            f"Pay() "
            f'{{ var x = _f.CreateClient(); return x.GetStringAsync("{U}/pay"); }}'
        ),
    },
    "Billing.cs",
    "http",
    H,
)
P["cs-constant"] = (
    {
        **cs,
        "Billing.cs": c(
            f'  private const string Base = "{U}";\n  private readonly HttpClient _http;\n'
            f"  public Billing(HttpClient http) {{ _http = http; }}\n"
            f'  public Task<string> Pay() => _http.GetStringAsync(Base + "/pay");'
        ),
    },
    "Billing.cs",
    "http",
    H,
)

# --- Rust
rs = {
    "Cargo.toml": (
        '[package]\nname = "a"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\n'
        'reqwest = "0.12"\n'
    )
}
P["rs-direct"] = (
    {
        **rs,
        "src/lib.rs": (
            f"pub async fn pay() -> reqwest::Result<String> "
            f'{{\n    reqwest::get("{U}/pay").await?.text().await\n}}\n'
        ),
    },
    "src/lib.rs",
    "http",
    H,
)
P["rs-injected"] = (
    {
        **rs,
        "src/lib.rs": (
            f"use reqwest::Client;\npub struct Billing {{ client: Client }}\nimpl "
            f"Billing "
            f"{{\n    pub async fn pay(&self) -> reqwest::Result<String> {{\n"
            f'        self.client.get("{U}/pay").send().await?.text().await\n'
            f"    }}\n}}\n"
        ),
    },
    "src/lib.rs",
    "http",
    H,
)
P["rs-constant"] = (
    {
        **rs,
        "src/lib.rs": (
            f'const BASE: &str = "{U}";\npub async fn pay(id: &str) -> '
            f"reqwest::Result<String> "
            f'{{\n    reqwest::get(format!("{{BASE}}/pay/{{id}}")).await?.text().await\n}}\n'
        ),
    },
    "src/lib.rs",
    "http",
    H,
)
