# 裁剪前后托管组件的离线元数据复核（dnfile.trim_review 示例）

本目录是任务“发布方给出裁剪前后两份托管组件，审计公开类型是变了还是只是
token 换号”的可运行复核样例。全部结论来自 ECMA-335 元数据的静态解析
（dnfile），不加载程序集、不执行 IL、不做反射。

## 一句话结论

- 三个公开类型（MetricCollector、MetricOptions、Bucket<T>）在裁剪后的
  小程序集里语义集合完全不变：按 命名空间 + 名称 + 泛型元数 全部一一配对，
  差异只是 MetadataToken/RID 行号重排（3/3 类型 token 改变，13 个存活方法
  token 全部改变）。
- 小程序集里同时发生了两类性质不同的事，出处各自独立：
  1. token 重排/复用：行被重排和压缩，同一语义实体换了 token，旧 token 数值
     还被别的行复用；这不是类型变更。
  2. 真实成员/类型删去：MetricCollector.FormatLegacy 方法与
     Publisher.Metrics.Internal.LegacyHelper 类型在小程序集中语义消失，
     且都能对上调用方裁剪声明里的 declared_removals。
- 共享泛型签名按语义比较：MetricCollector.Wrap<U> 的签名 blob 两侧字节不同
  （Envelope TypeRef 的编码索引 0x0D -> 0x11），解码后的语义树完全相同。
- 引用按程序集角色回查：对角色 contract 的 TrimAudit.Contracts.dll，
  IReportSink.Emit 引用沿 MemberRef -> TypeRef -> AssemblyRef 解析到合同
  程序集的具体行（语义签名匹配）；对包内未提供的 Vendor.Legacy，
  LegacyClient.Send 无法解析，结论保持 unproven（未证），不臆断。

## 运行

在仓库根目录执行（运行器会自动把仓库 src 置顶，避开 venv 里已安装的
dnfile 0.18.0 副本）：

    .venv/bin/python examples/trim_audit/run_review.py

只复跑复核、不重建夹具：

    .venv/bin/python examples/trim_audit/run_review.py --no-build

也可以直接用库 CLI（需要 PYTHONPATH=src）：

    PYTHONPATH=src .venv/bin/python -m dnfile.trim_review \
      --before examples/trim_audit/fixtures/Publisher.Metrics.Before.dll \
      --after  examples/trim_audit/fixtures/Publisher.Metrics.After.dll \
      --declaration examples/trim_audit/fixtures/caller-trim-declaration.json \
      --ref examples/trim_audit/fixtures/refs/TrimAudit.Contracts.dll \
      --json-out examples/trim_audit/out/review_evidence.json \
      --text-out examples/trim_audit/out/review_report.txt

重新生成夹具（手写 PE/CLI 写入器，无需 dotnet/mono）：

    PYTHONPATH=src .venv/bin/python examples/trim_audit/trim_fixtures.py

产物：

- fixtures/Publisher.Metrics.Before.dll        裁剪前组件（role=component_before）
- fixtures/Publisher.Metrics.After.dll         裁剪后小程序集（role=component_after）
- fixtures/refs/TrimAudit.Contracts.dll        调用方/发布方提供的合同程序集（role=contract）
- fixtures/caller-trim-declaration.json        调用方裁剪声明（根清单 + 预期删项 + 角色）
- fixtures/caller-trim-roots.xml               同内容的 ILLink/TrimmerRootDescriptor 形态
- out/review_report.txt                        中文复核备忘录（人读）
- out/review_evidence.json                     全量证据（token、行号、文件偏移、映射、引用链）

## 夹具如何编排“token 重排 + 真实删去同时发生”

生成器刻意让两侧表行顺序不同，使 token 变化可复现：

- AssemblyRef 顺序：before 为 mscorlib(1)、TrimAudit.Contracts(2)、
  Vendor.Legacy(3)；after 为 mscorlib(1)、Vendor.Legacy(2)、
  TrimAudit.Contracts(3)。
- TypeRef 顺序随之改变：before 的 IReportSink=2、Envelope=3、LegacyClient=4；
  after 的 LegacyClient=2、IReportSink=3、Envelope=4。
- MemberRef 行序对调：before MemberRef[1]=IReportSink.Emit、[2]=
  LegacyClient.Send；after MemberRef[1]=Send、[2]=Emit。
- TypeDef 顺序：before 为 MetricCollector[2]、MetricOptions[3]、Bucket<T>[4]、
  Internal.LegacyHelper[5]；after 为 MetricOptions[2]、Bucket<T>[3]、
  MetricCollector[4]，并删除 Internal.LegacyHelper。
- MethodDef 全局顺序因类型重排而整体位移；MetricCollector 内再删掉
  FormatLegacy（before MethodDef[4]）。

MetadataToken = 表号(高 8 位) + 行 RID(低 24 位)，RID 就是 #~ 表行流里的
位置；重排/删行必然改 token，但语义身份不变。

## 关键出处（以本次生成产物为准，偏移为 PE 文件内字节偏移）

token 重排出处（语义同一、行位置不同）：

- MetricCollector：before TypeDef[2] token 0x02000002 file_offset=0x35C
  -> after TypeDef[4] token 0x02000004 file_offset=0x378。
- MetricOptions：before TypeDef[3] 0x02000003 @0x36A -> after TypeDef[2]
  0x02000002 @0x35C。
- Bucket<T>：before TypeDef[4] 0x02000004 @0x378 -> after TypeDef[3]
  0x02000003 @0x36A（泛型元数均为 1，GenericParam 表 42 行）。
- MetricCollector.Wrap<U>：before MethodDef[6] 0x06000006 -> after
  MethodDef[13] 0x0600000D。
- token 复用警示：0x06000004 在 before 是 MetricCollector.FormatLegacy
  （@0x3D0），在 after 却属于 MetricOptions.get_RetryCount
  （MethodDef[4] @0x3C2）。按 token 直接配对会把“已删方法”误当成“换号”。

真实删去出处（语义缺失 + 声明对账）：

- 方法 FormatLegacy：裁剪前 MethodDef[4] token 0x06000004
  file_offset=0x3D0，规范签名 instance string(float64)；after 的
  MetricCollector（TypeDef[4] 仍在）下无同名同语义方法。声明出处
  caller-trim-declaration.json 的 /declared_removals/0
  （basis: legacy numeric formatter is not rooted by the caller），
  对账状态 declared_removal_observed。
- 类型 Internal.LegacyHelper：裁剪前 TypeDef[5] token 0x02000005
  file_offset=0x386；after 无此类型。声明出处
  /declared_removals/1，状态 declared_removal_observed。

泛型语义比较：

- Wrap<U> 的签名 blob：
  before 300115120d011e001e00（0x06000006）
  after  3001151211011e001e00（0x0600000D）
  其中 0x0D=13 与 0x11=17 是签名内压缩编码的 TypeDefOrRef：分别指向
  before TypeRef[3] Envelope 与 after TypeRef[4] Envelope。解码并按
  各模块表解析后，规范签名同为
  instance,generic TrimAudit.Contracts!TrimAudit.Contracts.Envelope<M#0>(M#0)，
  判定 semantic_equal=true、blob_bytes_differ=true。
- Bucket<T>.Add / GetValue 的 T#0 泛型参数签名两侧语义相等（blob 相同、
  方法 token 改变）。

引用回查出处（按角色）：

- 已证实链（contract 角色）：after MemberRef[2] IReportSink.Emit
  token 0x0A000002 @0x458 -> TypeRef[3] TrimAudit.Contracts.IReportSink
  -> AssemblyRef[3] TrimAudit.Contracts 1.0.0.0 -> 包内
  refs/TrimAudit.Contracts.dll 的 TypeDef[2] IReportSink
  （0x02000002 @0x336）-> MethodDef[1] Emit（0x06000001 @0x358），
  匹配依据 semantic_signature。调用点：after MetricCollector.Record
  MethodDef[11]（0x0600000B @0x424）内 callvirt 0x0A000002，
  IL RVA 0x3053。
- 未证链（外部缺失）：after MemberRef[1] Vendor.Legacy.Telemetry.LegacyClient.Send
  token 0x0A000001 @0x452，签名 static void(string)，调用点为
  MetricCollector.Flush MethodDef[12]（0x0600000C @0x432）内 call
  0x0A000001（IL RVA 0x305D）。其 AssemblyRef 为 Vendor.Legacy 2.1.0.0
  （after AssemblyRef[2]），但角色程序集清单中没有 Vendor.Legacy.dll，
  无法在离线条件下核对被调成员是否存在/签名/版本，处置记为 unproven。

## 复核引擎的判定纪律（src/dnfile/trim_review.py）

- 跨版本配对只用语义键：类型用 (命名空间, 名称, 泛型元数)；方法用
  (名称, 方法泛型元数, 形参规范签名)；字段/属性用 (名称, 规范类型)。
  旧 token 只进入“是否换号”的证据，绝不参与配对。
- 签名 blob 经 ECMA-335 解码器变成与 token 无关的语义树（基元、!0/!!0
  泛型参数、CLASS/VALUETYPE、GENERICINST、SZARRAY/PTR/BYREF/ARRAY、
  自定义修饰跳过），再输出规范字符串做结构比较。
- 引用解析使用调用方声明里的程序集角色与 --ref 提供的角色程序集；
  mscorlib/System.* 等框架引用记为 framework_name_only；其余无法解析的
  外部成员一律 unproven。
- 裁剪声明同时做根清单对账（root_present）和预期删项对账
  （declared_removal_observed / mismatch）。
- 报告 JSON 中每条证据都带 table/row/token/file_offset/label，可直接回到
  两份 DLL 的 #~ 表行复核。

## 测试

    .venv/bin/python -m pytest tests/test_trim_review.py -q

测试在临时目录重新生成整套夹具，覆盖：公开类型仅 token 重排、
FormatLegacy/LegacyHelper 真实删去且声明对账、token 数值复用、泛型签名
blob 不同但语义相等、合同引用链解析成功、Vendor 外部引用保持 unproven、
ILLink XML 根清单解析。
