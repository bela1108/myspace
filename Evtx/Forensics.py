import hashlib
import json
import os
from copy import deepcopy

from .Nodes import (
    BXmlTypeNode,
    NameStringNode,
    RootNode,
    SYSTEM_TOKENS,
    TemplateInstanceNode,
    TemplateNode,
    node_dispatch_table,
)


CHUNK_SIZE = 0x10000
FILE_HEADER_SIZE = 0x1000
MANIFEST_SCHEMA_VERSION = 1


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _chunk_index(chunk):
    return max(0, (chunk.offset() - FILE_HEADER_SIZE) // CHUNK_SIZE)


def _chunk_relative_offset(node):
    return node.offset() - node._chunk.offset()


def _traverse(node, callback, visited):
    node_id = (type(node), node.offset(), getattr(node, "length", lambda: 0)())
    if node_id in visited:
        return
    visited.add(node_id)
    callback(node)

    tag_end_offset = None
    if isinstance(node, RootNode):
        children = node._children(end_tokens=[SYSTEM_TOKENS.EndOfStreamToken])
    elif isinstance(node, TemplateNode):
        children = []
        if node.data_length():
            offset = node.tag_length()
            end_offset = node.length()
            data_end = node.tag_length() + node.data_length()
            tag_end_offset = node.offset() + data_end
            while offset < end_offset:
                token = node.unpack_byte(offset) & 0x0F
                child_class = node_dispatch_table[token]
                child = child_class(node._buf, node.offset() + offset, node._chunk, node)
                children.append(child)
                if child.offset() + child.length() > tag_end_offset:
                    break
                offset += child.length()
    else:
        children = node.children()

    if isinstance(node, TemplateInstanceNode):
        template = TemplateNode(
            node._buf,
            node._chunk.offset() + node.template_offset(),
            node._chunk,
            node,
        )
        _traverse(template, callback, visited)
        return

    for child in children:
        if (
            isinstance(node, TemplateNode)
            and tag_end_offset is not None
            and child.offset() + child.length() > tag_end_offset
        ):
            break
        _traverse(child, callback, visited)


def _contains(container, offset, length):
    container_end = container["offset"] + container["length"]
    return container["offset"] <= offset and offset + length <= container_end


def _source_metadata(source_path, buf, include_metadata):
    metadata = {}
    if source_path is not None:
        metadata["path"] = source_path
        if include_metadata:
            metadata["size"] = os.path.getsize(source_path)
            with open(source_path, "rb") as source_file:
                metadata["sha256"] = hashlib.sha256(source_file.read()).hexdigest()
    elif buf is not None:
        metadata["size"] = len(buf)
    return metadata


class EvidenceManifestBuilder:
    def __init__(self, source_path=None, include_metadata=True):
        self.source_path = source_path
        self.include_metadata = include_metadata
        self.fragments = {}
        self.events = []

    def _fragment_id(self, fragment_type, chunk_index, relative_offset):
        return "chunk-{}-{}-{:08x}".format(chunk_index, fragment_type, relative_offset)

    def _add_fragment(
        self,
        fragment_type,
        chunk_index,
        chunk,
        relative_offset,
        length,
        metadata=None,
        providers=None,
    ):
        absolute_offset = chunk.offset() + relative_offset
        key = (chunk_index, fragment_type, relative_offset)
        fragment_id = self._fragment_id(fragment_type, chunk_index, relative_offset)
        existing = self.fragments.get(key)
        if existing is not None:
            if existing["length"] != length or existing["sha256"] != _sha256(
                chunk._buf[absolute_offset : absolute_offset + length]
            ):
                raise ValueError(
                    "Conflicting evidence fragment at chunk {}, offset {}".format(chunk_index, hex(relative_offset))
                )
            if providers:
                for provider in providers:
                    if provider not in existing["contained_by_fragments"]:
                        existing["contained_by_fragments"].append(provider)
            return existing

        data = chunk._buf[absolute_offset : absolute_offset + length]
        fragment = {
            "id": fragment_id,
            "type": fragment_type,
            "required": True,
            "chunk_index": chunk_index,
            "chunk_relative_offset": relative_offset,
            "offset": absolute_offset,
            "length": length,
            "sha256": _sha256(data),
            "contained_by_fragments": list(providers or []),
        }
        if self.include_metadata and metadata:
            fragment["metadata"] = metadata
        self.fragments[key] = fragment
        return fragment

    def _providers_for(self, chunk, offset, length):
        providers = []
        for fragment in self.fragments.values():
            if fragment["chunk_index"] != _chunk_index(chunk):
                continue
            if fragment["offset"] == offset:
                continue
            if _contains(fragment, offset, length):
                providers.append(fragment["id"])
        return providers

    def _add_template(self, template, chunk_index):
        relative_offset = _chunk_relative_offset(template)
        providers = self._providers_for(template._chunk, template.offset(), template.length())
        metadata = {
            "template_id": template.template_id(),
            "template_guid": template.guid(),
            "data_length": template.data_length(),
        }
        fragment = self._add_fragment(
            "template",
            chunk_index,
            template._chunk,
            relative_offset,
            template.length(),
            metadata=metadata,
            providers=providers,
        )
        return fragment

    def _add_name_string(self, node, chunk_index):
        relative_offset = node.string_offset()
        name_node = NameStringNode(node._buf, node._chunk.offset() + relative_offset, node._chunk, node)
        providers = []
        if relative_offset >= node.offset() - node._chunk.offset():
            providers = self._providers_for(name_node._chunk, name_node.offset(), name_node.length())
        metadata = {"string": name_node.string()}
        return self._add_fragment(
            "name_string",
            chunk_index,
            name_node._chunk,
            relative_offset,
            name_node.length(),
            metadata=metadata,
            providers=providers,
        )

    def _collect_dependencies(self, node, chunk_index, dependencies):
        visited = set()

        def collect(current):
            if hasattr(current, "string_offset"):
                dependencies.add(self._add_name_string(current, chunk_index)["id"])

            if isinstance(current, TemplateInstanceNode):
                relative_template_offset = current.template_offset()
                if relative_template_offset <= current.offset() - current._chunk.offset():
                    return
                template = TemplateNode(
                    current._buf,
                    current._chunk.offset() + relative_template_offset,
                    current._chunk,
                    current,
                )
                dependencies.add(self._add_template(template, chunk_index)["id"])

        _traverse(node, collect, visited)

    def _collect_substitution_dependencies(self, root, chunk_index, dependencies):
        for substitution in root.substitutions():
            if isinstance(substitution, BXmlTypeNode):
                self._collect_dependencies(substitution.root(), chunk_index, dependencies)

    def add_record(self, record):
        chunk = record._chunk
        chunk_index = _chunk_index(chunk)
        record_metadata = {
            "record_number": record.record_num(),
            "timestamp": record.timestamp().isoformat(),
        }
        record_fragment = self._add_fragment(
            "record",
            chunk_index,
            chunk,
            _chunk_relative_offset(record),
            record.size(),
            metadata=record_metadata,
        )

        root = record.root()
        if not isinstance(root, RootNode):
            raise TypeError("record.root() must return a RootNode")

        instance = root.template_instance()
        template = root.template()
        template_fragment = self._add_template(template, chunk_index)
        dependencies = {record_fragment["id"], template_fragment["id"]}

        template_dependencies = set()
        self._collect_dependencies(template, chunk_index, template_dependencies)
        dependencies.update(template_dependencies)
        self._collect_substitution_dependencies(root, chunk_index, dependencies)

        event = {
            "record_number": record.record_num(),
            "chunk_index": chunk_index,
            "record_fragment": record_fragment["id"],
            "template_instance": {
                "template_fragment": template_fragment["id"],
                "template_id": template.template_id(),
                "resident": instance.is_resident_template(),
                "chunk_relative_offset": instance.template_offset(),
            },
            "required_fragments": sorted(dependencies),
        }
        if self.include_metadata:
            event["metadata"] = {
                "record_offset": record.offset(),
                "record_size": record.size(),
                "chunk_offset": chunk.offset(),
            }
        self.events.append(event)

    def build(self, buf=None):
        fragments = sorted(self.fragments.values(), key=lambda item: (item["offset"], item["type"]))
        fragment_ids = {fragment["id"] for fragment in fragments}
        for event in self.events:
            missing = set(event["required_fragments"]) - fragment_ids
            if missing:
                raise ValueError("Missing required fragment(s): {}".format(", ".join(sorted(missing))))
            event["required_fragments"] = sorted(event["required_fragments"])

        manifest = {
            "schema_version": MANIFEST_SCHEMA_VERSION,
            "source": _source_metadata(self.source_path, buf, self.include_metadata),
            "fragments": fragments,
            "events": sorted(self.events, key=lambda event: (event["chunk_index"], event["record_number"])),
        }
        for fragment in manifest["fragments"]:
            for dependency in fragment["contained_by_fragments"]:
                if dependency not in fragment_ids:
                    raise ValueError("Missing containing fragment {}".format(dependency))
        return manifest


def build_evidence_manifest(records, source_path=None, include_metadata=True):
    records = list(records)
    builder = EvidenceManifestBuilder(source_path=source_path, include_metadata=include_metadata)
    buf = None
    for record in records:
        buf = record._buf
        builder.add_record(record)
    return builder.build(buf=buf)


def write_evidence_bundle(manifest, output_dir, manifest_name="evidence_manifest.json", source_path=None):
    manifest = deepcopy(manifest)
    os.makedirs(output_dir, exist_ok=True)
    fragments_dir = os.path.join(output_dir, "fragments")
    os.makedirs(fragments_dir, exist_ok=True)

    for fragment in manifest["fragments"]:
        if fragment["contained_by_fragments"]:
            continue
        output_path = os.path.join(fragments_dir, fragment["id"] + ".bin")
        with open(output_path, "wb") as fragment_file:
            fragment_file.write(
                _read_source_fragment(
                    manifest,
                    fragment,
                    source_path=source_path or manifest.get("source", {}).get("path"),
                )
            )
        fragment["output_path"] = os.path.relpath(output_path, output_dir)

    manifest_path = os.path.join(output_dir, manifest_name)
    with open(manifest_path, "w", encoding="utf-8") as manifest_file:
        json.dump(manifest, manifest_file, indent=2, sort_keys=True)
        manifest_file.write("\n")
    return manifest_path


def _read_source_fragment(manifest, fragment, source_path=None):
    if source_path is None:
        raise ValueError("A source EVTX path is required to read fragment bytes")
    with open(source_path, "rb") as source_file:
        source_file.seek(fragment["offset"])
        return source_file.read(fragment["length"])


def verify_manifest(manifest, source_path=None, bundle_dir=None):
    errors = []
    source = manifest.get("source", {})
    explicit_source_path = source_path
    if bundle_dir is None:
        source_path = source_path or source.get("path")
    if source_path is None and bundle_dir is None:
        return {"ok": False, "errors": ["a source EVTX path or bundle directory is required"]}
    source_size = source.get("size")
    if source_size is not None:
        for fragment in manifest["fragments"]:
            if fragment["offset"] + fragment["length"] > source_size:
                errors.append("{}: fragment extends beyond source file".format(fragment["id"]))

    if bundle_dir is None and source.get("sha256"):
        if source_path is None:
            errors.append("source path is required to verify source hash")
        else:
            with open(source_path, "rb") as source_file:
                source_hash = hashlib.sha256(source_file.read()).hexdigest()
            if source_hash != source["sha256"]:
                errors.append("source sha256 mismatch")
    elif bundle_dir is not None and explicit_source_path is not None and source.get("sha256"):
        with open(explicit_source_path, "rb") as source_file:
            source_hash = hashlib.sha256(source_file.read()).hexdigest()
        if source_hash != source["sha256"]:
            errors.append("source sha256 mismatch")

    fragments_by_id = {fragment["id"]: fragment for fragment in manifest["fragments"]}
    for event in manifest["events"]:
        template_fragment = fragments_by_id.get(event["template_instance"]["template_fragment"])
        if template_fragment is None:
            errors.append("event {}: missing template fragment".format(event["record_number"]))
            continue
        template_id = template_fragment.get("metadata", {}).get("template_id")
        if template_id is not None and template_id != event["template_instance"]["template_id"]:
            errors.append("event {}: template id mismatch".format(event["record_number"]))
        for fragment_id in event["required_fragments"]:
            if fragment_id not in fragments_by_id:
                errors.append("event {}: missing required fragment {}".format(event["record_number"], fragment_id))
    if errors:
        return {"ok": False, "errors": errors}

    for fragment in manifest["fragments"]:
        data = None
        if bundle_dir is not None and fragment.get("output_path"):
            output_path = os.path.join(bundle_dir, fragment["output_path"])
            try:
                with open(output_path, "rb") as fragment_file:
                    data = fragment_file.read()
            except OSError as exc:
                errors.append("{}: cannot read fragment file: {}".format(fragment["id"], exc))
                continue
        elif bundle_dir is not None and fragment["contained_by_fragments"]:
            provider_id = next(
                (
                    provider
                    for provider in fragment["contained_by_fragments"]
                    if fragments_by_id[provider].get("output_path")
                ),
                None,
            )
            if provider_id is None:
                errors.append("{}: missing extracted containing fragment".format(fragment["id"]))
                continue
            provider = fragments_by_id[provider_id]
            provider_path = os.path.join(bundle_dir, provider["output_path"])
            try:
                with open(provider_path, "rb") as provider_file:
                    provider_data = provider_file.read()
                relative_offset = fragment["offset"] - provider["offset"]
                data = provider_data[relative_offset : relative_offset + fragment["length"]]
            except (OSError, KeyError) as exc:
                errors.append("{}: cannot read contained fragment: {}".format(fragment["id"], exc))
                continue
        elif source_path is not None or (bundle_dir is None and explicit_source_path is not None):
            data = _read_source_fragment(manifest, fragment, source_path or explicit_source_path)
        else:
            errors.append("{}: no source or bundle data available".format(fragment["id"]))
            continue

        if len(data) != fragment["length"]:
            errors.append("{}: length mismatch".format(fragment["id"]))
        elif _sha256(data) != fragment["sha256"]:
            errors.append("{}: sha256 mismatch".format(fragment["id"]))

    return {"ok": not errors, "errors": errors}
