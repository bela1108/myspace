#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Delivery proof for scoped field-category claim authorization.

Scenario (see the task brief):

* The compliance group allows supplier A (entity "supplier-packaging",
  test key 1) to confirm the "packaging" field category.
* A second entity ("license-authority", test key 2) is qualified to
  confirm the "license" field category.
* One and the same signed JSON delivery checklist carries both signatures,
  two categories of checklist items, one composite (multi-category) item
  and one unknown business field.
* Afterwards only supplier A's line-alpha packaging grant is revoked.

This script builds the deterministic fixture, evaluates the same signed JSON
against (1) the publication-time policy snapshot and (2) the current policy
after the scoped revocation, writes the evidence artifacts under delivery/
and asserts that the revocation is strictly local:

  packaging @ line-alpha -> revoked (supplier A)
  packaging @ line-beta  -> accepted (same supplier, other product line)
  license   @ line-alpha -> accepted (other entity, untouched)
  license   @ line-beta  -> accepted
  composite item         -> partial (packaging revoked, license accepted)
  unknown category       -> explicit unknown_category in both views
  both Ed25519 signatures -> still verify through signedjson's own API

Run with the project virtualenv:

    .venv/bin/python delivery/delivery_checklist.py
"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import nacl.signing  # noqa: E402

from signedjson.claims import (  # noqa: E402
    MODE_CURRENT_REVIEW,
    MODE_PUBLICATION_PROOF,
    STATUS_ACCEPTED,
    STATUS_REVOKED,
    STATUS_UNKNOWN_CATEGORY,
    AuthorizationRegistry,
    AcceptanceReport,
    KeyRing,
    evaluate_claims,
    format_acceptance_report,
)
from signedjson.key import (  # noqa: E402
    decode_verify_key_base64,
    encode_signing_key_base64,
    encode_verify_key_base64,
    get_verify_key,
)
from signedjson.sign import sign_json, verify_signed_json  # noqa: E402

DELIVERY_DIR = Path(__file__).resolve().parent

ENTITY_A = "supplier-packaging"
ENTITY_B = "license-authority"

ROLE_A = "packaging_field_supplier"
ROLE_B = "license_field_authority"

CATEGORY_PACKAGING = "packaging"
CATEGORY_LICENSE = "license"
CATEGORY_UNKNOWN = "carbon_footprint"

LINE_ALPHA = "line-alpha"
LINE_BETA = "line-beta"

ALPHA_LABEL = "product_line=%s" % LINE_ALPHA
BETA_LABEL = "product_line=%s" % LINE_BETA

KEY_VERSION_A = "supplier-a"
KEY_VERSION_B = "license-b"
KEY_ID_A = "ed25519:%s" % KEY_VERSION_A
KEY_ID_B = "ed25519:%s" % KEY_VERSION_B

# Fixed test seeds so the two test keys and every artifact are reproducible.
SEED_A = bytes([0x11]) * 32
SEED_B = bytes([0x22]) * 32

CHECKLIST_ID = "DELIVERY-CHECKLIST-20261203-099"
ISSUED_AT = "2026-12-03T09:00:00+08:00"
REVOKED_AT = "2026-12-03T15:30:00+08:00"
REVIEW_AT = "2026-12-03T16:00:00+08:00"
REVOCATION_ID = "REV-A-PKG-ALPHA-20261203"


@dataclass
class ProofCheck:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class DeliveryScenario:
    signed: Dict[str, Any]
    ring: KeyRing
    key_a: Any
    key_b: Any
    registry: AuthorizationRegistry
    publication_report: AcceptanceReport
    current_report: AcceptanceReport
    publication_policy: Any
    current_policy: Any


def _test_key(seed: bytes, version: str) -> nacl.signing.SigningKey:
    key = nacl.signing.SigningKey(seed)
    key.alg = "ed25519"
    key.version = version
    return key


def build_checklist() -> Dict[str, Any]:
    """The one delivery checklist: two categories of items plus edge cases."""
    return {
        "checklist_id": CHECKLIST_ID,
        "title": "合规交付清单：包装字段与许可证字段确认",
        "program": "compliance-field-category-claims/v1",
        "issued_at": ISSUED_AT,
        "delivery_batch": "ds20261202-myspace-py130-099",
        "items": [
            {
                "item_id": "PKG-ALPHA-001",
                "field": "outer_packaging",
                "field_label": "包装字段：alpha 产品线外包装",
                "category": CATEGORY_PACKAGING,
                "product_line": LINE_ALPHA,
                "value": {
                    "material": "corrugated-board",
                    "layers": 5,
                    "sealing": "pressure-sensitive-tape",
                    "moisture_barrier": True,
                },
            },
            {
                "item_id": "PKG-BETA-001",
                "field": "inner_packaging",
                "field_label": "包装字段：beta 产品线内包装",
                "category": CATEGORY_PACKAGING,
                "product_line": LINE_BETA,
                "value": {
                    "bag_material": "pe",
                    "food_contact": True,
                    "seal_strength_n": 42,
                },
            },
            {
                "item_id": "LIC-ALPHA-001",
                "field": "license_certificate",
                "field_label": "许可证字段：alpha 产品线资质",
                "category": CATEGORY_LICENSE,
                "product_line": LINE_ALPHA,
                "value": {
                    "license_no": "LIC-ED-ALPHA-2026-0001",
                    "issuer": "合规许可证主体（测试密钥 B）",
                    "valid_from": "2026-01-01",
                    "valid_until": "2027-12-31",
                },
            },
            {
                "item_id": "LIC-BETA-001",
                "field": "license_certificate",
                "field_label": "许可证字段：beta 产品线资质",
                "category": CATEGORY_LICENSE,
                "product_line": LINE_BETA,
                "value": {
                    "license_no": "LIC-ED-BETA-2026-0002",
                    "issuer": "合规许可证主体（测试密钥 B）",
                    "valid_from": "2026-01-01",
                    "valid_until": "2027-12-31",
                },
            },
            {
                "item_id": "COMBO-ALPHA-001",
                "field": "packaging_license_combo",
                "field_label": "组合字段：包装 + 许可证（alpha 产品线）",
                "categories": [CATEGORY_PACKAGING, CATEGORY_LICENSE],
                "product_line": LINE_ALPHA,
                "value": {
                    "packaging_summary": "外包装与内包装均由供应商甲确认",
                    "license_ref": "LIC-ED-ALPHA-2026-0001",
                },
            },
            {
                "item_id": "BIZ-UNKNOWN-001",
                "field": "carbon_footprint_metric",
                "field_label": "未知业务字段：碳足迹计量（未纳入字段类别目录）",
                "category": CATEGORY_UNKNOWN,
                "product_line": LINE_ALPHA,
                "value": {"kg_co2e_per_unit": 1.234, "method": "test-method"},
            },
        ],
    }


def build_registry() -> AuthorizationRegistry:
    """Compliance grants: A owns packaging, B owns license, per product line."""
    registry = AuthorizationRegistry(
        known_categories=[CATEGORY_PACKAGING, CATEGORY_LICENSE]
    )
    registry.add_grant(
        ENTITY_A,
        CATEGORY_PACKAGING,
        {"product_line": LINE_ALPHA},
        grant_id="GRANT-A-PKG-ALPHA",
        granted_at=ISSUED_AT,
        reason="合规组准许供应商甲确认 alpha 产品线包装字段",
    )
    registry.add_grant(
        ENTITY_A,
        CATEGORY_PACKAGING,
        {"product_line": LINE_BETA},
        grant_id="GRANT-A-PKG-BETA",
        granted_at=ISSUED_AT,
        reason="合规组准许供应商甲确认 beta 产品线包装字段",
    )
    registry.add_grant(
        ENTITY_B,
        CATEGORY_LICENSE,
        {"product_line": LINE_ALPHA},
        grant_id="GRANT-B-LIC-ALPHA",
        granted_at=ISSUED_AT,
        reason="另一主体乙具备 alpha 产品线许可证字段确认资格",
    )
    registry.add_grant(
        ENTITY_B,
        CATEGORY_LICENSE,
        {"product_line": LINE_BETA},
        grant_id="GRANT-B-LIC-BETA",
        granted_at=ISSUED_AT,
        reason="另一主体乙具备 beta 产品线许可证字段确认资格",
    )
    return registry


def build_scenario() -> DeliveryScenario:
    """Build, sign and evaluate the full before/after revocation scenario."""
    key_a = _test_key(SEED_A, KEY_VERSION_A)
    key_b = _test_key(SEED_B, KEY_VERSION_B)

    signed = sign_json(build_checklist(), ENTITY_A, key_a)
    signed = sign_json(signed, ENTITY_B, key_b)

    ring = KeyRing()
    ring.register(ENTITY_A, get_verify_key(key_a))
    ring.register(ENTITY_B, get_verify_key(key_b))

    registry = build_registry()

    # Publication-time proof: policy snapshot before any revocation.
    publication_policy = registry.snapshot()
    publication_report = evaluate_claims(
        signed,
        ring,
        publication_policy,
        mode=MODE_PUBLICATION_PROOF,
        evaluated_at=ISSUED_AT,
    )

    # Later event: revoke only supplier A's alpha packaging designation.
    registry.revoke(
        ENTITY_A,
        CATEGORY_PACKAGING,
        {"product_line": LINE_ALPHA},
        revocation_id=REVOCATION_ID,
        revoked_at=REVOKED_AT,
        reason="仅撤销供应商甲 alpha 指定产品线的包装字段确认资格",
    )
    current_policy = registry.snapshot()
    current_report = evaluate_claims(
        signed,
        ring,
        current_policy,
        mode=MODE_CURRENT_REVIEW,
        evaluated_at=REVIEW_AT,
    )

    return DeliveryScenario(
        signed=signed,
        ring=ring,
        key_a=key_a,
        key_b=key_b,
        registry=registry,
        publication_report=publication_report,
        current_report=current_report,
        publication_policy=publication_policy,
        current_policy=current_policy,
    )


def _conclusion(report: AcceptanceReport, category: str, label: str) -> Dict[str, Any]:
    return report.category_conclusions[category][label]


def _field(report: AcceptanceReport, item_id: str) -> Any:
    return next(field for field in report.fields if field.item_id == item_id)


def _check(name: str, condition: bool, detail: str = "") -> ProofCheck:
    return ProofCheck(name=name, passed=bool(condition), detail=detail)


def check_proof(scenario: DeliveryScenario) -> List[ProofCheck]:
    """Assert the exact localized-revocation proof from the reports."""
    pub = scenario.publication_report
    cur = scenario.current_report
    checks: List[ProofCheck] = []

    checks.append(
        _check(
            "PUB-01 发布时两把测试密钥的签名均通过 signedjson 原验证",
            pub.proof_intact and pub.signature_summary["valid"] == 2,
            str(pub.signature_summary),
        )
    )
    pub_pkg_alpha = _conclusion(pub, CATEGORY_PACKAGING, ALPHA_LABEL)
    pub_pkg_beta = _conclusion(pub, CATEGORY_PACKAGING, BETA_LABEL)
    pub_lic_alpha = _conclusion(pub, CATEGORY_LICENSE, ALPHA_LABEL)
    pub_lic_beta = _conclusion(pub, CATEGORY_LICENSE, BETA_LABEL)

    checks.append(
        _check(
            "PUB-02 发布时 packaging/line-alpha 由供应商甲 accepted",
            pub_pkg_alpha["status"] == STATUS_ACCEPTED
            and pub_pkg_alpha["signers"] == [ENTITY_A],
            str(pub_pkg_alpha["status"]),
        )
    )
    checks.append(
        _check(
            "PUB-03 发布时 packaging/line-beta 由供应商甲 accepted",
            pub_pkg_beta["status"] == STATUS_ACCEPTED
            and pub_pkg_beta["signers"] == [ENTITY_A],
            str(pub_pkg_beta["status"]),
        )
    )
    checks.append(
        _check(
            "PUB-04 发布时 license/line-alpha 由主体乙 accepted",
            pub_lic_alpha["status"] == STATUS_ACCEPTED
            and pub_lic_alpha["signers"] == [ENTITY_B],
            str(pub_lic_alpha["status"]),
        )
    )
    checks.append(
        _check(
            "PUB-05 发布时 license/line-beta 由主体乙 accepted",
            pub_lic_beta["status"] == STATUS_ACCEPTED
            and pub_lic_beta["signers"] == [ENTITY_B],
            str(pub_lic_beta["status"]),
        )
    )
    pub_combo = _field(pub, "COMBO-ALPHA-001")
    checks.append(
        _check(
            "PUB-06 发布时组合字段 COMBO-ALPHA（包装+许可证）完整 accepted",
            pub_combo.accepted and not pub_combo.partial and pub_combo.status == STATUS_ACCEPTED,
            pub_combo.status,
        )
    )
    pub_unknown = _field(pub, "BIZ-UNKNOWN-001")
    checks.append(
        _check(
            "PUB-07 发布时未知业务字段 carbon_footprint 有明确 unknown_category 结论",
            pub_unknown.status == STATUS_UNKNOWN_CATEGORY and not pub_unknown.accepted,
            pub_unknown.status,
        )
    )

    checks.append(
        _check(
            "CUR-01 撤销后同一份签名 JSON 的两份签名仍可验证（发布证明保留）",
            cur.proof_intact and cur.signature_summary["valid"] == 2,
            str(cur.signature_summary),
        )
    )
    cur_pkg_alpha = _conclusion(cur, CATEGORY_PACKAGING, ALPHA_LABEL)
    checks.append(
        _check(
            "CUR-02 撤销范围命中：packaging/line-alpha 对供应商甲为 revoked",
            cur_pkg_alpha["status"] == STATUS_REVOKED
            and cur_pkg_alpha["signers"] == [ENTITY_A]
            and any(REVOCATION_ID in reason for reason in cur_pkg_alpha["reasons"]),
            "%s %s" % (cur_pkg_alpha["status"], cur_pkg_alpha["reasons"]),
        )
    )
    cur_pkg_beta = _conclusion(cur, CATEGORY_PACKAGING, BETA_LABEL)
    checks.append(
        _check(
            "CUR-03 局部生效：同一供应商 packaging/line-beta 仍 accepted",
            cur_pkg_beta["status"] == STATUS_ACCEPTED
            and cur_pkg_beta["signers"] == [ENTITY_A],
            str(cur_pkg_beta["status"]),
        )
    )
    cur_lic_alpha = _conclusion(cur, CATEGORY_LICENSE, ALPHA_LABEL)
    cur_lic_beta = _conclusion(cur, CATEGORY_LICENSE, BETA_LABEL)
    checks.append(
        _check(
            "CUR-04 另一主体 license/line-alpha 不受撤销影响仍 accepted",
            cur_lic_alpha["status"] == STATUS_ACCEPTED
            and cur_lic_alpha["signers"] == [ENTITY_B],
            str(cur_lic_alpha["status"]),
        )
    )
    checks.append(
        _check(
            "CUR-05 另一主体 license/line-beta 不受撤销影响仍 accepted",
            cur_lic_beta["status"] == STATUS_ACCEPTED
            and cur_lic_beta["signers"] == [ENTITY_B],
            str(cur_lic_beta["status"]),
        )
    )

    cur_combo = _field(cur, "COMBO-ALPHA-001")
    combo_by_category = {item.category: item for item in cur_combo.category_results}
    checks.append(
        _check(
            "CUR-06 组合字段 COMBO-ALPHA 明确为 partial（包装 revoked + 许可证 accepted）",
            cur_combo.partial
            and not cur_combo.accepted
            and cur_combo.status == STATUS_REVOKED
            and combo_by_category[CATEGORY_PACKAGING].status == STATUS_REVOKED
            and combo_by_category[CATEGORY_LICENSE].status == STATUS_ACCEPTED,
            "field=%s packaging=%s license=%s"
            % (
                cur_combo.status,
                combo_by_category[CATEGORY_PACKAGING].status,
                combo_by_category[CATEGORY_LICENSE].status,
            ),
        )
    )
    cur_pkg_item = _field(cur, "PKG-ALPHA-001")
    checks.append(
        _check(
            "CUR-07 alpha 独立包装清单项结论为 revoked",
            cur_pkg_item.status == STATUS_REVOKED and not cur_pkg_item.partial,
            cur_pkg_item.status,
        )
    )
    cur_unknown = _field(cur, "BIZ-UNKNOWN-001")
    checks.append(
        _check(
            "CUR-08 当前复核中未知业务字段仍为明确 unknown_category",
            cur_unknown.status == STATUS_UNKNOWN_CATEGORY,
            cur_unknown.status,
        )
    )
    checks.append(
        _check(
            "CUR-09 发布时快照结论保持 accepted，未被后续撤销改写",
            pub_pkg_alpha["status"] == STATUS_ACCEPTED
            and scenario.publication_policy.to_dict()["revocations"] == [],
            str(pub_pkg_alpha["status"]),
        )
    )
    return checks


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + chr(10),
        encoding="utf-8",
    )


def write_core_artifacts(
    scenario: DeliveryScenario, out_dir: Path = DELIVERY_DIR
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    keys_payload = {
        "warning": "Deterministic TEST-ONLY Ed25519 keys for the delivery proof. "
        "They are public test fixtures and must never be used in production.",
        "algorithm": "ed25519",
        "note": "Seeds are fixed constants so the proof is reproducible.",
        "keys": [
            {
                "entity": ENTITY_A,
                "role": ROLE_A,
                "key_id": KEY_ID_A,
                "version": KEY_VERSION_A,
                "seed_hex": SEED_A.hex(),
                "signing_key_base64": encode_signing_key_base64(scenario.key_a),
                "verify_key_base64": encode_verify_key_base64(
                    get_verify_key(scenario.key_a)
                ),
            },
            {
                "entity": ENTITY_B,
                "role": ROLE_B,
                "key_id": KEY_ID_B,
                "version": KEY_VERSION_B,
                "seed_hex": SEED_B.hex(),
                "signing_key_base64": encode_signing_key_base64(scenario.key_b),
                "verify_key_base64": encode_verify_key_base64(
                    get_verify_key(scenario.key_b)
                ),
            },
        ],
    }
    _write_json(out_dir / "test_keys.json", keys_payload)
    _write_json(out_dir / "delivery_checklist.signed.json", scenario.signed)

    _write_json(
        out_dir / "publication_review.json",
        {
            "description": "Publication-time field-category acceptance proof using the "
            "policy snapshot before the scoped revocation.",
            "mode": scenario.publication_report.mode,
            "policy_snapshot": scenario.publication_policy.to_dict(),
            "report": scenario.publication_report.to_dict(),
        },
    )
    _write_json(
        out_dir / "current_review.json",
        {
            "description": "Current re-review after revoking only supplier A "
            "packaging for line-alpha.",
            "mode": scenario.current_report.mode,
            "policy_snapshot": scenario.current_policy.to_dict(),
            "report": scenario.current_report.to_dict(),
        },
    )


def verify_artifacts_on_disk(out_dir: Path = DELIVERY_DIR) -> List[ProofCheck]:
    """Reload the written artifacts and run the original verify_signed_json."""
    checks: List[ProofCheck] = []
    signed_path = out_dir / "delivery_checklist.signed.json"
    keys_path = out_dir / "test_keys.json"
    try:
        document = json.loads(signed_path.read_text(encoding="utf-8"))
        keys_payload = json.loads(keys_path.read_text(encoding="utf-8"))
    except Exception as exc:  # pragma: no cover - defensive
        return [ProofCheck("DISK-00 交付产物可读取", False, repr(exc))]

    signatures = document.get("signatures", {})
    checks.append(
        ProofCheck(
            "DISK-01 交付清单签名文件可重载且含两类主体签名",
            set(signatures) == {ENTITY_A, ENTITY_B},
            "entities=%s" % sorted(signatures),
        )
    )

    for entry in keys_payload["keys"]:
        entity = entry["entity"]
        try:
            verify_key = decode_verify_key_base64(
                "ed25519", entry["version"], entry["verify_key_base64"]
            )
            verify_signed_json(document, entity, verify_key)
        except Exception as exc:
            checks.append(
                ProofCheck(
                    "DISK-02 磁盘产物走 signedjson 原验证：%s" % entity,
                    False,
                    str(exc),
                )
            )
        else:
            checks.append(
                ProofCheck(
                    "DISK-02 磁盘产物走 signedjson 原验证：%s" % entity,
                    True,
                    entry["key_id"],
                )
            )
    return checks


def write_proof_checks(
    engine_checks: List[ProofCheck],
    legacy_checks: List[ProofCheck],
    out_dir: Path = DELIVERY_DIR,
) -> None:
    all_checks = engine_checks + legacy_checks
    _write_json(
        out_dir / "proof_checks.json",
        {
            "proof": "scoped revocation locality with two categories and two test keys",
            "checklist_id": CHECKLIST_ID,
            "revocation_id": REVOCATION_ID,
            "all_passed": all(check.passed for check in all_checks),
            "total": len(all_checks),
            "passed": sum(1 for check in all_checks if check.passed),
            "checks": [asdict(check) for check in all_checks],
        },
    )


def main() -> int:
    scenario = build_scenario()
    engine_checks = check_proof(scenario)
    write_core_artifacts(scenario)
    legacy_checks = verify_artifacts_on_disk()
    all_checks = engine_checks + legacy_checks
    write_proof_checks(engine_checks, legacy_checks)

    print(format_acceptance_report(scenario.publication_report))
    print()
    print(format_acceptance_report(scenario.current_report))
    print()
    print("PROOF CHECKS")
    for check in all_checks:
        status = "PASS" if check.passed else "FAIL"
        detail = "" if check.passed or not check.detail else " :: " + check.detail
        print("%s | %s%s" % (status, check.name, detail))

    failed = [check for check in all_checks if not check.passed]
    if failed:
        print("DELIVERY PROOF FAILED: %d check(s) failed" % len(failed))
        return 1
    print(
        "DELIVERY PROOF PASSED: %d checks; evidence written to %s"
        % (len(all_checks), DELIVERY_DIR)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
