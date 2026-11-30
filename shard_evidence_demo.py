#!/usr/bin/env python3
# ruff: noqa: RUF001, RUF002, RUF003
"""分片化发布清册的 in-toto 验证演示.

同一套构建布局（layout）按 debug / release 两种编译配置并行生产，
批准方（layout owner）只签收特定配置与组件的对应关系。本脚本：

1. 正向验证：检查发布清册每个分片（step）是否有足够的具体构建证明
   （满足 threshold 的已签名 link），并区分公共材料（src/*）与
   配置专属材料（out/<config>/*）。
2. 证据感知：对跨分片合并后的制品 dist/bundle.bin 回溯其来源分片。
3. 反向演示：用一个签名有效（已验）但录自错误配置的 link 替身，
   展示验证如何定位被错借出去的配置分片。

运行：.venv/bin/python shard_evidence_demo.py
"""

import glob
import logging
import os
import sys
import tempfile
from pathlib import Path

from securesystemslib.signer import CryptoSigner

from in_toto.exceptions import Error as InTotoError
from in_toto.models.layout import Inspection, Layout, Step
from in_toto.models.metadata import Metablock
from in_toto.runlib import in_toto_run
from in_toto.verifylib import in_toto_verify, load_links_for_layout

CONFIGS = ("debug", "release")
COMMON_SRC = "src/*"

BUILD_PY = """
import pathlib
import sys

config = sys.argv[1]
out_dir = pathlib.Path("out") / config
out_dir.mkdir(parents=True, exist_ok=True)
payload = b"".join(
    p.read_bytes() for p in sorted(pathlib.Path("src").glob("*"))
)
(out_dir / ("app-" + config + ".o")).write_bytes(
    config.encode() + b":" + payload
)
print("built config:", config)
"""

PACKAGE_PY = """
import pathlib

parts = []
for config in ("debug", "release"):
    shard_dir = pathlib.Path("out") / config
    if shard_dir.is_dir():
        parts += sorted(shard_dir.glob("*"))
pathlib.Path("dist").mkdir(exist_ok=True)
pathlib.Path("dist/bundle.bin").write_bytes(
    b"".join(p.read_bytes() for p in parts)
)
print("merged shards:", [str(p) for p in parts])
"""

INSPECT_PY = """
import pathlib
import sys

data = pathlib.Path("dist/bundle.bin").read_bytes()
ok = b"debug:" in data and b"release:" in data
print("bundle carries both configs:", ok)
sys.exit(0 if ok else 1)
"""


def pub_dict(signer):
    """从 signer 取出带 keyid 的公钥字典."""
    key_dict = signer.public_key.to_dict()
    key_dict["keyid"] = signer.public_key.keyid
    return key_dict


def write_project(workdir):
    """在 workdir 中布置源码与构建/打包/审查脚本."""
    src = workdir / "src"
    src.mkdir(parents=True)
    (src / "main.c").write_text("int main(void) { return 0; }\n")
    (src / "lib.c").write_text("int lib(void) { return 42; }\n")
    (workdir / "build.py").write_text(BUILD_PY)
    (workdir / "package.py").write_text(PACKAGE_PY)
    (workdir / "inspect_bundle.py").write_text(INSPECT_PY)


def make_layout(owner_signer, func_signers):
    """构建并签发发布清册（layout），返回签好名的 Metablock."""
    layout = Layout()
    layout.set_relative_expiration(days=30)
    for signer in func_signers.values():
        layout.add_functionary_key(pub_dict(signer))

    # 两个配置专属的构建分片：公共材料 src/* 进，配置专属产物出。
    for config in CONFIGS:
        step = Step(name="build-" + config)
        step.expected_command = [sys.executable, "build.py", config]
        step.pubkeys = [func_signers[config].public_key.keyid]
        step.threshold = 1
        step.expected_materials = [
            ["ALLOW", COMMON_SRC],
            ["DISALLOW", "*"],
        ]
        step.expected_products = [
            ["CREATE", "out/" + config + "/*"],
            ["DISALLOW", "*"],
        ]
        layout.steps.append(step)

    # 合并分片：配置专属产物按分片对应，公共材料由两个分片共同佐证。
    package = Step(name="package")
    package.expected_command = [sys.executable, "package.py"]
    package.pubkeys = [func_signers["package"].public_key.keyid]
    package.threshold = 1
    package.expected_materials = [
        ["MATCH", "out/debug/*", "WITH", "PRODUCTS", "FROM", "build-debug"],
        [
            "MATCH",
            "out/release/*",
            "WITH",
            "PRODUCTS",
            "FROM",
            "build-release",
        ],
        ["MATCH", COMMON_SRC, "WITH", "MATERIALS", "FROM", "build-debug"],
        ["MATCH", COMMON_SRC, "WITH", "MATERIALS", "FROM", "build-release"],
        ["DISALLOW", "*"],
    ]
    package.expected_products = [
        ["CREATE", "dist/*"],
        ["DISALLOW", "*"],
    ]
    layout.steps.append(package)

    # 终审：确认合并制品确实来自 package 分片，公共材料未被掉包。
    audit = Inspection(name="audit-bundle")
    audit.run = [sys.executable, "inspect_bundle.py"]
    audit.expected_materials = [
        ["MATCH", "dist/*", "WITH", "PRODUCTS", "FROM", "package"],
        ["MATCH", COMMON_SRC, "WITH", "MATERIALS", "FROM", "build-debug"],
    ]
    layout.inspect.append(audit)

    metablock = Metablock(signed=layout)
    metablock.create_signature(owner_signer)
    return metablock


def run_supply_chain(func_signers, borrow_config=None):
    """按布局执行各分片并留下 link 证据.

    borrow_config 不为 None 时，该配置分片不真正构建，而是把 debug
    配置的构建过程录进自己的 link（仍由本分片授权钥匙签名），
    模拟“错借配置”的替身证据。
    """
    for config in CONFIGS:
        actual = "debug" if config == borrow_config else config
        in_toto_run(
            "build-" + config,
            ["src"],
            ["out/" + actual],
            [sys.executable, "build.py", actual],
            signer=func_signers[config],
        )
    in_toto_run(
        "package",
        ["out", "src"],
        ["dist"],
        [sys.executable, "package.py"],
        signer=func_signers["package"],
    )


def print_layout_rules(layout):
    """打印清册规则，区分公共材料与配置专属材料."""
    print("== 发布清册规则（批准方签收的配置/组件对应） ==")
    for step in layout.steps:
        print(f"[分片] {step.name}  threshold={step.threshold}")
        for rule in step.expected_materials + step.expected_products:
            pattern = rule[1]
            if pattern.startswith("src/"):
                kind = "公共材料"
            elif pattern.startswith(("out/", "dist/")):
                kind = "配置专属/组件"
            else:
                kind = "兜底"
            print(f"    ({kind}) {' '.join(rule)}")
    for insp in layout.inspect:
        print(f"[终审] {insp.name}")
        for rule in insp.expected_materials:
            print(f"    {' '.join(rule)}")


def print_shard_evidence(layout, links):
    """逐分片核对具体构建证明是否足够（threshold）."""
    print("== 各分片的具体构建证明 ==")
    for step in layout.steps:
        shard_links = links[step.name]
        enough = len(shard_links) >= step.threshold
        mark = "足够" if enough else "不足"
        print(
            f"[分片] {step.name}: link {len(shard_links)}/"
            f"threshold {step.threshold} -> {mark}"
        )
        for keyid, metadata in shard_links.items():
            link = metadata.signed
            print(
                f"    link 签名者 {keyid[:8]}  "
                f"材料 {len(link.materials)} 项  "
                f"产物 {len(link.products)} 项  "
                f"命令 {' '.join(link.command)}"
            )


def trace_bundle(links):
    """回溯合并制品 dist/bundle.bin 的跨分片证据链."""
    print("== 合并制品的跨分片证据链 ==")
    package_link = next(iter(links["package"].values())).signed
    bundle = package_link.products["dist/bundle.bin"]
    print(
        f"dist/bundle.bin  sha256={bundle['sha256'][:16]}...  "
        "(package 分片产物)"
    )
    for path, artifact in sorted(package_link.materials.items()):
        for config in CONFIGS:
            step_name = "build-" + config
            for metadata in links[step_name].values():
                link = metadata.signed
                for kind in ("products", "materials"):
                    other = getattr(link, kind).get(path)
                    if other and other["sha256"] == artifact["sha256"]:
                        if path.startswith("out/"):
                            tag = "配置专属"
                        else:
                            tag = "公共材料"
                        print(f"    {path}  <- {step_name} ({kind}, {tag})")


def verify(layout_path, owner_pub):
    """加载清册并执行完整验证，返回 (是否通过, 异常或None)."""
    metablock = Metablock.load(layout_path)
    key_dict = {owner_pub["keyid"]: owner_pub}
    try:
        in_toto_verify(metablock, key_dict)
    except InTotoError as exc:
        return False, exc
    return True, None


def diagnose_borrow(step_name, func_signers):
    """对替身 link 验签并指出它实际录自哪个配置."""
    print("== 替身 link 分析 ==")
    config = step_name.removeprefix("build-")
    signer = func_signers[config]
    for path in sorted(glob.glob(step_name + ".*.link")):
        metadata = Metablock.load(path)
        try:
            metadata.verify_signature(pub_dict(signer))
            sig_status = "签名有效（已验，且出自本分片授权钥匙）"
        except Exception:  # noqa: BLE001
            sig_status = "签名无效"
        link = metadata.signed
        command = " ".join(link.command)
        products = sorted(link.products)
        borrowed = "debug" if "debug" in command else "?"
        print(f"    文件 {path}")
        print(f"    签名: {sig_status}")
        print(f"    记录命令: {command}")
        print(f"    记录产物: {products}")
        print(
            f"    => 分片 {step_name} 的证据实际录自配置 "
            f"'{borrowed}'，即 {borrowed} 配置被错借到 {config} 分片"
        )


def scenario(workdir, borrow_config=None):
    """在独立 workdir 中跑一遍完整流程，返回验证是否通过."""
    owner = CryptoSigner.generate_ed25519()
    func_signers = {
        name: CryptoSigner.generate_ed25519() for name in (*CONFIGS, "package")
    }
    write_project(workdir)
    layout = make_layout(owner, func_signers)
    layout.dump(str(workdir / "root.layout"))

    old_cwd = os.getcwd()
    os.chdir(workdir)
    try:
        run_supply_chain(func_signers, borrow_config=borrow_config)
        links = load_links_for_layout(layout.signed, ".")
        print_shard_evidence(layout.signed, links)
        ok, error = verify("root.layout", pub_dict(owner))
        if ok:
            trace_bundle(links)
        else:
            print(f"== 验证失败: {type(error).__name__} ==")
            print(f"    {error}")
            if borrow_config:
                diagnose_borrow("build-" + borrow_config, func_signers)
        return ok
    finally:
        os.chdir(old_cwd)


def main():
    logging.basicConfig(
        level=logging.WARNING, format="%(levelname)s: %(message)s"
    )
    base = Path(tempfile.mkdtemp(prefix="in-toto-shards-"))

    display_signers = {
        name: CryptoSigner.generate_ed25519() for name in (*CONFIGS, "package")
    }
    display_owner = CryptoSigner.generate_ed25519()
    print_layout_rules(make_layout(display_owner, display_signers).signed)
    print()

    print("# 场景一：各配置分片证据齐全")
    pass_dir = base / "pass"
    pass_dir.mkdir()
    ok_pass = scenario(pass_dir)
    print(f"场景一验证结果: {'通过' if ok_pass else '失败'}\n")

    print("# 场景二：release 分片错借了 debug 配置的构建证据")
    fail_dir = base / "borrowed"
    fail_dir.mkdir()
    ok_fail = scenario(fail_dir, borrow_config="release")
    print(f"场景二验证结果: {'通过' if ok_fail else '失败（符合预期）'}")

    print(f"\n演示工作目录（含 link 证据）: {base}")
    return 0 if ok_pass and not ok_fail else 1


if __name__ == "__main__":
    sys.exit(main())
