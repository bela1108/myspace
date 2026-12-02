# in-toto-evidence

```{eval-rst}
.. argparse::
  :ref: in_toto.in_toto_evidence.create_parser
  :prog: in-toto-evidence
  :noepilog: true
```

`in-toto-evidence` compares two or more copies of the same link offline. It
does not run commands or read artifact bytes. Instead it separates:

- **exit declarations**: `signed.byproducts.return-value` claims,
- **signable content**: the exact canonical JSON or DSSE PAE bytes covered by
  signatures, and
- **confirmed evidence**: signature verification results and artifact digest
  claims checked against explicitly supplied verifier keys.

Every record has a state of `confirmed`, `refuted`, or `unknown`. Unknown
records include a JSON path such as `signed.byproducts.return-value`, so a
stale link missing that field still retains conclusions about its signature
and artifacts.

Use `--verifiers` for PEM or JSON public keys, or `--layout` to take verifier
keys and step authorization from a signed layout. `--export-fields` accepts
dotted ledger paths, which allows a small review packet to be sent to another
team without including stdout, stderr, or unrelated link fields:

```console
in-toto-evidence \
  --link with-byproducts.link artifacts-only.link \
  --verifiers functionary.pub \
  --export review.json \
  --export-fields link_name exit_declaration.state gaps
```
