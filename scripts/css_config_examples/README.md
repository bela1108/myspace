# CSSSanitizer 配置收紧验收样本

css_config_checker.py 的验收夹具，证明“部门配置 + 租户配置合并后，租户只收紧允许能力”。

## 配置对

- department.json：部门基线，允许 color / background-color / font-size / text-align / width（HTML 范围）与 fill / stroke / stroke-width（SVG 范围）。
- tenant_tightened.json：租户合并结果，仅删除能力（无害属性 color、SVG 属性 stroke-width），并含重复声明（text-align、fill）与大小写变体（WIDTH）以验证归一化。
- tenant_unknown_extension.json：租户引入了本 bleach 版本未知类别的扩展属性 scroll-behavior，检查器必须返回 UNKNOWN。
- tenant_loosened.json：租户新增了已知类别属性 cursor，检查器必须判 LOOSENED（反例，用于验证检查器不会误报收紧）。

## 运行

    python scripts/css_config_checker.py scripts/css_config_examples/department.json scripts/css_config_examples/tenant_tightened.json --verify

期望：verdict=TIGHTENED，退出码 0；差异样本中无害属性 color 出现在部门清洗输出、消失于租户清洗输出，cross-check 与实际清洗引擎输出一致。

退出码约定：0=tightened/equal，1=loosened，2=unknown，3=用法错误。
