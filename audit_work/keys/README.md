# 临时测试密钥目录

- `key_meta.json`：本演示使用的 Ed25519 临时密钥元数据（含公钥与测试私钥，权限 600）。
- `verify_key.ed25519-temp-test-066.b64`：公钥（unpadded base64，原始 32 字节），离线验签信任锚。
- `signing_key.ed25519-temp-test-066.b64`：测试私钥，仅用于生成演示证明。

这些密钥每次运行 `python -m investigation_audit demo --rebuild` 都会重新生成，
不对应任何真实身份或生产系统。
