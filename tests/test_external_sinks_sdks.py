# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for A-8b: email, payments/OAuth, webhooks, and LLM external sink rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.graph_rules import classify_token_rule
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore


@pytest.mark.parametrize(
    ("eco", "pos", "neg", "canonical"),
    [
        ("go", "net/smtp.NewClient", "github.com/acme/smtp_helper", "smtp"),
        ("go", "github.com/domodwyer/mailyak/v3.New", "github.com/acme/mailyak_helper", "smtp"),
        ("pypi", "resend.Emails.send", "acme.resend_helper.send", "resend"),
        ("pypi", "django.core.mail.send_mail", "acme.mail_helper.send", "smtp"),
        ("npm", "resend.emails.send", "acme.resend_helper.send", "resend"),
        (
            "maven",
            "org.springframework.mail.javamail.JavaMailSender",
            "com.acme.mail.Helper",
            "smtp",
        ),
        ("nuget", "System.Net.Mail.SmtpClient", "Acme.MailHelper.Send", "smtp"),
        ("go", "github.com/coreos/go-oidc/v3/oidc.NewProvider", "github.com/acme/oidc", "oidc"),
        ("pypi", "authlib.integrations.starlette_client.OAuth", "acme.authlib_helper", "oauth2"),
        ("npm", "openid-client.Issuer.discover", "acme.openid_client_helper", "oidc"),
        (
            "maven",
            "org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager",
            "com.acme.oauth2.Helper",
            "oauth2",
        ),
        ("cargo", "oauth2::basic::BasicClient", "my_oauth2_helper::Client", "oauth2"),
        ("go", "github.com/nicholas-fedor/shoutrrr.Send", "github.com/acme/shoutrrr", "webhook"),
        ("pypi", "svix.Svix", "acme.svix_helper.send", "webhook"),
        ("npm", "svix.Webhook", "acme.svix_helper.verify", "webhook"),
        ("pypi", "slack_sdk.WebClient", "acme.slack_helper.post", "slack"),
        ("npm", "discord.js.Client", "server.notification-providers.discord", "discord"),
        ("go", "google.golang.org/genai.NewClient", "github.com/acme/genai_helper", "google-genai"),
        ("npm", "@anthropic-ai/sdk.Anthropic", "acme.anthropic_helper.chat", "anthropic"),
        ("pypi", "litellm.completion", "acme.litellm_helper.complete", "llm"),
    ],
)
def test_external_sink_sdk_rules_positive_and_negative(
    eco: str, pos: str, neg: str, canonical: str
) -> None:
    hit = classify_token_rule(pos, ecosystem=eco)
    assert hit is not None and hit[0] == "sink" and hit[2] == canonical
    assert classify_token_rule(neg, ecosystem=eco) is None


def test_sdk_sinks_emitted_without_uptime_kuma_style_over_emission(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "email").mkdir(parents=True)
    (repo / "ai").mkdir(parents=True)
    (repo / "server" / "notification-providers").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (repo / "email" / "client.go").write_text(
        'package email\n\nimport "net/smtp"\n\n'
        'func Send() error {\n    return smtp.SendMail("mx:25", nil, "a@b", nil, nil)\n}\n',
        encoding="utf-8",
    )
    (repo / "ai" / "gemini.go").write_text(
        'package ai\n\nimport (\n    "context"\n    "google.golang.org/genai"\n)\n\n'
        "func New(ctx context.Context) (*genai.Client, error) {\n"
        "    return genai.NewClient(ctx, nil)\n}\n",
        encoding="utf-8",
    )
    (repo / "server" / "notification-providers" / "slack.js").write_text(
        'class Slack { name = "slack"; send(msg) { return msg; } }\nmodule.exports = Slack;\n',
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        graph = build_graph(store, repo)
    ext_targets = {
        e["target"] for e in graph.get("edges", []) if str(e.get("target", "")).startswith("ext:")
    }
    assert "ext:smtp" in ext_targets
    assert "ext:google-genai" in ext_targets
    assert "ext:slack" not in ext_targets
