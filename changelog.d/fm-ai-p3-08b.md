type: added

New `check-arch --ai-audit` flag reports advisory AI-code audit diagnostics: frontend routes that reach no backend handler, and backend handlers nothing calls. It also drops forbidden-dependency violations backed only by noise edges (for example calls to DTOs or entities), so those no longer fail the run.
