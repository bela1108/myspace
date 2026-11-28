"""
Offline delivery planning and post-signing review built on XML signatures.

This module provides a small workflow on top of :class:`signxml.XMLSigner` and :class:`signxml.XMLVerifier`:

* :meth:`DeliveryPlan.build` scans a local packaging directory (a main file plus its attachments) and records
  each item's ownership, digest, and approval ID in an XML delivery plan.
* :meth:`DeliveryPlan.sign` seals the plan with an enveloped XML signature so it can be carried offline.
* :func:`review_delivery` re-checks the signed plan after signing: it verifies the signature, then reconciles
  every planned item against the files found in the (possibly relocated) packaging directory, reporting per-item
  confirmations that trace back to the plan.

Items are identified by their path relative to the packaging directory, so same-named attachments owned by
different samples are tracked independently.
"""

from __future__ import annotations

import argparse
import hashlib
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any
from uuid import uuid4

from lxml.etree import Element, SubElement, _Element, fromstring, tostring

from .exceptions import InvalidInput, InvalidSignature
from .signer import XMLSigner
from .util import namespaces
from .verifier import SignatureConfiguration, XMLVerifier

_PLAN_TAG = "DeliveryPlan"
_ITEM_TAGS = {"Main": "main", "Attachment": "attachment"}


@dataclass(frozen=True)
class DeliveryItem:
    """
    A single file tracked by a :class:`DeliveryPlan`: either the main file or an attachment.
    """

    item_id: str
    "Unique identifier of the item within the plan."
    kind: str
    'Either `"main"` or `"attachment"`.'
    name: str
    "Base name of the file. Attachments owned by different samples may share the same name."
    owner: str
    "Ownership of the item, derived from the first component of its relative path (empty for top-level files)."
    path: str
    "Path of the file relative to the packaging directory, using forward slashes."
    digest: str
    "Hex-encoded SHA-256 digest of the file content at plan time."
    approval_id: str
    "Approval ID recorded for the item, carried into the signed plan."
    digest_algorithm: str = "SHA-256"
    "Name of the digest algorithm used."


@dataclass(frozen=True)
class DeliveryPlan:
    """
    An offline delivery plan listing a main file and its attachments, with ownership, digest, and approval ID
    for each item. Use :meth:`build` to create a plan from a packaging directory, :meth:`sign` to seal it
    with an enveloped XML signature, and :func:`review_delivery` to reconcile it against the actual files.
    """

    plan_id: str
    "Unique identifier of the plan."
    approval_id: str
    "Approval ID of the delivery, applied to every planned item."
    created: str
    "ISO 8601 creation timestamp of the plan."
    items: tuple[DeliveryItem, ...]
    "Planned items: the main file first, then the attachments in the order they were given."

    @classmethod
    def build(
        cls,
        root: str,
        main: str,
        attachments: list[str] | tuple[str, ...],
        *,
        approval_id: str,
        plan_id: str | None = None,
        created: str | None = None,
    ) -> DeliveryPlan:
        """
        Build a delivery plan by scanning a local packaging directory.

        :param root: Path of the packaging directory on disk.
        :param main: Path of the main file, relative to ``root``.
        :param attachments: Paths of the attachment files, relative to ``root``. Attachments in different
            subdirectories may share the same base name; each is tracked by its full relative path.
        :param approval_id: Approval ID to record for every planned item.
        :param plan_id: Plan identifier. A random one is generated if omitted.
        :param created: Creation timestamp. The current UTC time is used if omitted.
        """
        paths = [_normalize_relpath(main)] + [_normalize_relpath(path) for path in attachments]
        if len(set(paths)) != len(paths):
            raise InvalidInput(f"Duplicate file paths in delivery plan: {paths}")
        items = []
        for index, relpath in enumerate(paths):
            kind = "main" if index == 0 else "attachment"
            item_id = "main" if index == 0 else f"attachment-{index}"
            items.append(
                DeliveryItem(
                    item_id=item_id,
                    kind=kind,
                    name=PurePosixPath(relpath).name,
                    owner=_owner_of(relpath),
                    path=relpath,
                    digest=_sha256_file(f"{root}/{relpath}"),
                    approval_id=approval_id,
                )
            )
        return cls(
            plan_id=plan_id or f"plan-{uuid4().hex}",
            approval_id=approval_id,
            created=created or datetime.now(timezone.utc).isoformat(timespec="seconds"),
            items=tuple(items),
        )

    def to_xml(self) -> _Element:
        """
        Serialize the plan to an unsigned ``DeliveryPlan`` XML element.
        """
        root = Element(_PLAN_TAG)
        root.set("Id", self.plan_id)
        root.set("ApprovalId", self.approval_id)
        root.set("Created", self.created)
        for item in self.items:
            tag = "Main" if item.kind == "main" else "Attachment"
            element = SubElement(root, tag)
            element.set("Id", item.item_id)
            element.set("Name", item.name)
            element.set("Owner", item.owner)
            element.set("Path", item.path)
            element.set("DigestAlgorithm", item.digest_algorithm)
            element.set("Digest", item.digest)
            element.set("ApprovalId", item.approval_id)
        return root

    @classmethod
    def from_xml(cls, element: _Element) -> DeliveryPlan:
        """
        Parse a plan from an unsigned ``DeliveryPlan`` XML element (any ``Signature`` element is ignored).
        """
        if not isinstance(element.tag, str) or element.tag != _PLAN_TAG:
            raise InvalidInput(f"Expected a {_PLAN_TAG} element")
        items = []
        for child in element:
            if not isinstance(child.tag, str) or child.tag not in _ITEM_TAGS:
                continue
            items.append(
                DeliveryItem(
                    item_id=_required(child, "Id"),
                    kind=_ITEM_TAGS[child.tag],
                    name=_required(child, "Name"),
                    owner=_required(child, "Owner"),
                    path=_required(child, "Path"),
                    digest=_required(child, "Digest"),
                    approval_id=_required(child, "ApprovalId"),
                    digest_algorithm=child.get("DigestAlgorithm", "SHA-256"),
                )
            )
        return cls(
            plan_id=_required(element, "Id"),
            approval_id=_required(element, "ApprovalId"),
            created=_required(element, "Created"),
            items=tuple(items),
        )

    def sign(self, signer: XMLSigner | None = None, **sign_kwargs: Any) -> bytes:
        """
        Sign the plan with an enveloped XML signature and return the signed XML document. Keyword arguments
        (such as ``key`` and ``cert``) are passed to :meth:`signxml.XMLSigner.sign`.

        :param signer: The :class:`signxml.XMLSigner` to use. A default signer is created if omitted.
        """
        active_signer = signer if signer is not None else XMLSigner()
        signed = active_signer.sign(self.to_xml(), **sign_kwargs)
        return tostring(signed, xml_declaration=True, encoding="utf-8")


@dataclass(frozen=True)
class ItemConfirmation:
    """
    The post-signing reconciliation result for a single planned item.
    """

    item: DeliveryItem
    "The planned item being confirmed, as recorded in the (verified) plan."
    status: str
    'One of `"confirmed"`, `"digest_mismatch"`, or `"missing"`.'
    actual_digest: str | None
    "Hex-encoded SHA-256 digest of the file found on disk, or None if the file is missing."
    detail: str
    "Human-readable explanation of the confirmation result."


@dataclass(frozen=True)
class DeliveryReview:
    """
    The result of a post-signing review of a signed delivery plan against a packaging directory.
    """

    plan: DeliveryPlan
    "The plan recovered from the signed document."
    signature_ok: bool
    "Whether the XML signature on the plan verified successfully."
    confirmations: tuple[ItemConfirmation, ...]
    "Per-item confirmations, in plan order."
    signature_error: str | None = None
    "The signature verification error, if verification failed."

    @property
    def ok(self) -> bool:
        "True if the signature verified and every planned item was confirmed."
        return self.signature_ok and all(confirmation.status == "confirmed" for confirmation in self.confirmations)

    @property
    def affected(self) -> tuple[ItemConfirmation, ...]:
        "Confirmations for items that are not confirmed (digest mismatch or missing)."
        return tuple(confirmation for confirmation in self.confirmations if confirmation.status != "confirmed")


def review_delivery(
    signed_plan: bytes | str | _Element,
    root: str,
    *,
    x509_cert: Any = None,
    expect_config: SignatureConfiguration | None = None,
    verifier: XMLVerifier | None = None,
) -> DeliveryReview:
    """
    Review a signed delivery plan against the files in a packaging directory.

    The XML signature is verified first; then every planned item is looked up by its relative path under
    ``root`` and its digest is recomputed. Because items are located by relative path, the packaging
    directory may have been relocated or renamed since the plan was signed.

    :param signed_plan: The signed plan, as XML bytes, string, or an XML element.
    :param root: Path of the packaging directory to reconcile against.
    :param x509_cert: Trusted X.509 certificate for signature verification (PEM string or
        :class:`cryptography.x509.Certificate`).
    :param expect_config: Signature configuration expected during verification.
    :param verifier: The :class:`signxml.XMLVerifier` to use. A default verifier is created if omitted.
    """
    if isinstance(signed_plan, _Element):
        document = signed_plan
    else:
        data = signed_plan.encode("utf-8") if isinstance(signed_plan, str) else bytes(signed_plan)
        document = fromstring(data)
    active_verifier = verifier if verifier is not None else XMLVerifier()
    verify_kwargs: dict[str, Any] = {"x509_cert": x509_cert}
    if expect_config is not None:
        verify_kwargs["expect_config"] = expect_config
    signature_ok = True
    signature_error = None
    try:
        active_verifier.verify(document, **verify_kwargs)
    except InvalidSignature as error:
        signature_ok = False
        signature_error = str(error)
    unsigned = deepcopy(document)
    for signature in unsigned.findall(".//ds:Signature", namespaces=namespaces):
        signature.getparent().remove(signature)
    plan = DeliveryPlan.from_xml(unsigned)
    confirmations = tuple(_confirm_item(item, root) for item in plan.items)
    return DeliveryReview(
        plan=plan,
        signature_ok=signature_ok,
        confirmations=confirmations,
        signature_error=signature_error,
    )


def main(argv: list[str] | None = None) -> int:
    """
    Command line interface for offline delivery planning (``plan``) and post-signing review (``review``).
    """
    parser = argparse.ArgumentParser(
        prog="signxml.delivery",
        description="Offline delivery plan signing and post-signing review.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    plan_parser = commands.add_parser("plan", help="Build and sign a delivery plan.")
    plan_parser.add_argument("--root", required=True, help="Packaging directory to scan.")
    plan_parser.add_argument("--main", required=True, help="Main file, relative to the packaging directory.")
    plan_parser.add_argument(
        "--attachment", action="append", default=[], help="Attachment path relative to the packaging directory."
    )
    plan_parser.add_argument("--approval-id", required=True, help="Approval ID to record for every item.")
    plan_parser.add_argument("--plan-id", default=None, help="Plan identifier (random if omitted).")
    plan_parser.add_argument("--key", required=True, help="PEM private key file used for signing.")
    plan_parser.add_argument("--cert", required=True, help="PEM certificate file embedded in the signature.")
    plan_parser.add_argument("--out", required=True, help="Where to write the signed plan XML.")
    review_parser = commands.add_parser("review", help="Verify a signed plan and reconcile it against files.")
    review_parser.add_argument("--plan", required=True, help="Signed plan XML file.")
    review_parser.add_argument("--root", required=True, help="Packaging directory to reconcile against.")
    review_parser.add_argument("--cert", required=True, help="Trusted PEM certificate for verification.")
    args = parser.parse_args(argv)
    if args.command == "plan":
        with open(args.key, "rb") as fh:
            key = fh.read()
        with open(args.cert, "rb") as fh:
            cert = fh.read()
        plan = DeliveryPlan.build(
            args.root, args.main, args.attachment, approval_id=args.approval_id, plan_id=args.plan_id
        )
        signed = plan.sign(key=key, cert=cert)
        with open(args.out, "wb") as fh:
            fh.write(signed)
        print(f"plan {plan.plan_id} signed: {len(plan.items)} item(s) -> {args.out}")
        return 0
    with open(args.plan, "rb") as fh:
        signed_plan = fh.read()
    with open(args.cert, "rb") as fh:
        cert = fh.read()
    review = review_delivery(signed_plan, args.root, x509_cert=cert)
    print(f"signature: {'OK' if review.signature_ok else f'FAILED ({review.signature_error})'}")
    for confirmation in review.confirmations:
        item = confirmation.item
        owner = item.owner or "-"
        print(
            f"[{confirmation.status}] {item.kind} {item.path} "
            f"(owner={owner}, approval={item.approval_id}) {confirmation.detail}"
        )
    return 0 if review.ok else 1


def _normalize_relpath(path: str) -> str:
    return str(PurePosixPath(str(path).replace("\\", "/")))


def _owner_of(relpath: str) -> str:
    parts = PurePosixPath(relpath).parts
    return parts[0] if len(parts) > 1 else ""


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _required(element: _Element, attribute: str) -> str:
    value = element.get(attribute)
    if value is None:
        raise InvalidInput(f"Missing required attribute {attribute} on {element.tag}")
    return value


def _confirm_item(item: DeliveryItem, root: str) -> ItemConfirmation:
    path = f"{root}/{item.path}"
    try:
        actual_digest = _sha256_file(path)
    except OSError:
        return ItemConfirmation(item=item, status="missing", actual_digest=None, detail=f"file not found: {item.path}")
    if actual_digest == item.digest:
        return ItemConfirmation(
            item=item, status="confirmed", actual_digest=actual_digest, detail=f"sha256={actual_digest}"
        )
    return ItemConfirmation(
        item=item,
        status="digest_mismatch",
        actual_digest=actual_digest,
        detail=f"expected sha256={item.digest}, got sha256={actual_digest}",
    )


if __name__ == "__main__":
    raise SystemExit(main())
