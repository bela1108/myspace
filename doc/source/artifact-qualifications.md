# Artifact Qualifications on MATCH Rules

A plain `MATCH` artifact rule authorizes an artifact solely based on its path
and hash. This is ambiguous when two release flows share an in-toto step name
and publish an artifact with the same name for different authorized purposes,
for example a source package and a binary package produced in separate
repositories: a matching name alone cannot prove that both uses were approved.

Declarative qualification clauses extend `MATCH` rules with additional,
equality-based constraints on claims carried by the signed destination link.

## Rule Grammar

Qualification clauses are appended after the regular `MATCH` rule, in any
order:

```text
MATCH <pattern> [IN <source-path-prefix>] WITH (MATERIALS|PRODUCTS)
    [IN <destination-path-prefix>] FROM <step>
    [QUALIFIED format IS <value>]
    [QUALIFIED origin IS <value>]
    [QUALIFIED material-type IS <value>]

```

- `format` constrains the distribution format (for example `source` or
  `binary`).
- `origin` constrains the repository or source of origin.
- `material-type` constrains the material type as declared by the link.

Each qualifier key may appear at most once per rule. The keywords
`QUALIFIED`/`IS` and the qualifier keys are parsed case insensitively while
values are matched exactly and case sensitively.

## Link Claims

The signed destination link declares per-artifact claims in its
`environment` under the reserved key `in-toto-artifact-claims`:

```json
{
  "environment": {
    "in-toto-artifact-claims": {
      "pkg.tar.gz": {
        "format": "binary",
        "origin": "binary-repo",
        "material-type": "tarball"
      }
    }
  }
}
```

A qualified `MATCH` rule only consumes an artifact when every declared
qualifier equals the claim with the same key on the matched destination
artifact. Rules without qualifiers and links without the claims section are
completely unaffected, so existing layouts and links continue to verify
unchanged. The feature is purely additive: qualifications can only tighten
verification, never relax it.

## Requesting a Release

When a release is requested, the effective constraints on an actual input
object are therefore:

1. The artifact path must match the rule pattern and optional prefixes.
2. The hashes recorded by the source and destination links must be equal.
3. Every `QUALIFIED` clause must equal the corresponding claim of the
   destination link for that exact artifact.

Consequently, two links that record the same name and hash but declare
different `format`, `origin` or `material-type` claims are not interchangeable:
only the link whose claims satisfy the rule authorizes the requested purpose.

## Sublayout Inheritance

Qualification constraints propagate into delegated sublayouts. A sublayout
may only tighten the constraints it inherits:

- every inherited qualifier key must be present with the identical value on
  each `MATCH` rule of the sublayout;
- the sublayout may add further qualifier keys;
- dropping an inherited key, changing its value, or having no `MATCH` rule
  to carry inherited constraints fails verification.

Artifact claims on boundary links are aggregated into the sublayout's
summary link, so superlayout rules can evaluate them after recursion.

## Error Reporting

Failed qualifications raise `in_toto.exceptions.RuleVerificationError` that
identifies:

- the step or inspection and whether it is a material or product rule;
- the full `MATCH` rule and its constraints;
- the destination link and artifact whose claims did not satisfy the rule,
  including expected and actual values.
