# in-toto-alias-audit

```{eval-rst}
.. argparse::
  :ref: in_toto.in_toto_alias_audit.create_parser
  :prog: in-toto-alias-audit
  :noepilog: true
```

The audit is read-only.  It compares a reviewer-authored alias document with
materials recorded in archived link metadata and reports whether each group is
path-equivalent, content-equivalent, missing an original witness, or in
conflict.  Link files and signed metadata are never rewritten.

The alias input is a reviewable JSON document.  Each group gives the logical
canonical material and the archived paths recorded by the build machines.  The
optional review fields preserve who accepted the mapping and why.

```json
{
  "schema": "in-toto.material-aliases/v1",
  "aliases": [
    {
      "id": "archived-source-package",
      "canonical_material": "vendor/source.tar.gz",
      "reviewer": "reviewer@example.org",
      "reason": "Build hosts used different work directories.",
      "decision": "accepted-for-review",
      "paths": [
        "/archive/build-a/workspace/project/vendor/source.tar.gz",
        "/archive/build-b/ci/workspace/project/vendor/source.tar.gz"
      ]
    }
  ]
}
```

The report uses these classifications:

* `content_equivalent`: every declared path has a link witness and matching
  hashes for a shared algorithm; the group can be merged automatically.
* `path_equivalent`: every path is witnessed and the explicit alias maps the
  names, but the links do not provide comparable matching hash evidence.
* `missing_original_witness`: a declared alias path is not present in any
  loaded link material.
* `conflict`: shared hash algorithms disagree for paths in one alias group.

Contradictory alias ownership, unsupported schemas, and malformed JSON fail
fast as alias-input errors rather than producing a partial reconciliation.

Pass one or more PEM public keys with `--public-key` to verify link signatures
offline.  The JSON report includes the alias-file and link-file SHA-256 values,
link work directories, observations, comparisons, and findings.  The command
returns `0` when all groups are mergeable and signatures are valid, and `1`
when manual review or signature verification is required.
