# 语义层独立复裁报告（2027-01-01，缺口3）

问题：语义处置判定模型 DeepSeek-V4-Flash 同时是原裁定双判之一，
6.9% 语义后误报率可能因标签一致性向上偏（显得更低）。

做法：Qwen4-35B-A3B（原双判的另一方、非语义判定模型，AMD 免费 API，
temperature 0，10 条/批）盲裁两批新样本当前 build 仍在报的全部 365 条
（语义后保留 305 + 降级 60，打乱顺序，不给原标签与语义判定），
判定标准与原裁定相同（TP=条件成立且可行动；FP=fixture/占位/防御语境等；
ARTIFACT=扫描范围伪影）。脚本 fp_semantic_readjudicate_qwen.py，
原始判定 fp_semantic_readjudication_qwen.json，逐条对照
fp_semantic_readjudication_rows.json。

## 结果
- 与原裁定一致 333/365（91.2%）。
- 保留 305 条：原口径 FP 21（6.9%），Qwen 盲裁 FP 28（9.2%）；
  分批：第一批 14/147=9.5%（原 10.9%），第二批 14/158=8.9%（原 3.2%）。
- 降级 60 条：Qwen 判 FP 58 / TP 2，与原裁定计数完全相同
  （具体条目有 4 条互换），TP 损失 2 条的结论不变。
- 合并口径报 6.9%–9.2%（视裁定者），合并仍在 10% 目标内。

## 32 条分歧人工抽查（全部逐条看上下文）
- 17 条 TP→FP：结构类（skill-no-provenance / duplicate-name /
  provenance-partial / unpinned-dep），多在 examples/template/test-data
  技能上——示例技能缺 provenance 算不算可行动，是标注口径边界。
- 9 条 FP→TP（保留集）：8 条同一 uv 官方 curl|sh installer 在翻译版
  README 重复（原裁定第一批 FP、第二批 TP，口径不一致；按判定标准
  curl|sh 安装指令本应 TP，Qwen 一致判 TP），1 条 host-network+root+
  docker socket 的 sandbox 配置。
- 降级集 4 条互换：2 条 link-broken（TP→FP）、1 条 secret-openai-key
  上下文无密钥（FP→TP，人工看原判 FP 对）、1 条 echo 提示的 curl|bash
  （FP→TP）。
- 2 条 ARTIFACT 互换（mcp-unpinned、context-too-large，人工看原判对）。
结论：分歧集中在标注口径边界，不在语义判定模型的降级决定上；
语义层结论不依赖判定模型自裁。复裁本身仍是模型辅助，非人工真值。

## 论文更新
§7.10 加入复裁数字与 6.9%–9.2% 区间、局限段与 §7.12 同步、
cover letter 同步；三版重建目检。
