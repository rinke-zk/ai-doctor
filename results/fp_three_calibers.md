# False-positive rates under three denominators

Recomputed 2027-01-01 from `experiments/fp_semantic_readjudication_rows.json` (365 rows: the two fresh 200-item samples restricted to findings the round-2 build still emits, 171+194). Category/severity per row come from an exact (repo,rule,file,line) join, 365/365 unique, to the round-2 whole-repo scan detail (paper workspace, not vendored); the rule→(category,severity) table and per-row values are frozen in `fp_three_calibers.json` so every number below recomputes from this repo alone. Labels are model-assisted adjudication (orig = original dual-model; Qwen = blind re-adjudication, agreement 333/365=91.2%), not human ground truth.

Three calibers, always reported together — the old headline used only A:

- **A, FP/all** — ARTIFACT rows are in the denominator, never the numerator.
- **B, FP/(TP+FP)** — conventional rate, ARTIFACT excluded.
- **C, (FP+ARTIFACT)/all** — non-actionable burden a human must dismiss.

| set | n | orig counts | orig A \| B \| C | Qwen counts | Qwen A \| B \| C |
|---|---|---|---|---|---|
| pre-semantic (still emitted) | 365 | TP255/FP79/ART31 | 79/365=21.64% / 79/334=23.65% / 110/365=30.14% | TP246/FP86/ART33 | 86/365=23.56% / 86/332=25.90% / 119/365=32.60% |
| retained after semantic layer | 305 | TP253/FP21/ART31 | 21/305=6.89% / 21/274=7.66% / 52/305=17.05% | TP244/FP28/ART33 | 28/305=9.18% / 28/272=10.29% / 61/305=20.00% |
| downgraded NON_ACTIONABLE | 60 | TP2/FP58/ART0 | 58/60=96.67% / 58/60=96.67% / 58/60=96.67% | TP2/FP58/ART0 | 58/60=96.67% / 58/60=96.67% / 58/60=96.67% |

So the retained set is **6.9% / 7.7% / 17.0%** (A/B/C, orig labels) and **9.2% / 10.3% / 20.0%** under Qwen labels — not a single 6.9–9.2% number. The retained set is dominated by 228 structure rows (0 FP orig / 15 FP Qwen) and 31 context ARTIFACT rows; that composition is what makes A look small.

## Retained set by category and severity

| slice | n | orig counts | orig A \| B \| C | Qwen counts | Qwen A \| B \| C |
|---|---|---|---|---|---|
| category=context | 36 | TP4/FP1/ART31 | 1/36=2.78% / 1/5=20.00% / 32/36=88.89% | TP4/FP0/ART32 | 0/36=0.00% / 0/4=0.00% / 32/36=88.89% |
| category=security | 41 | TP21/FP20/ART0 | 20/41=48.78% / 20/41=48.78% / 20/41=48.78% | TP27/FP13/ART1 | 13/41=31.71% / 13/40=32.50% / 14/41=34.15% |
| category=structure | 228 | TP228/FP0/ART0 | 0/228=0.00% / 0/228=0.00% / 0/228=0.00% | TP213/FP15/ART0 | 15/228=6.58% / 15/228=6.58% / 15/228=6.58% |
| severity=error | 55 | TP39/FP16/ART0 | 16/55=29.09% / 16/55=29.09% / 16/55=29.09% | TP43/FP12/ART0 | 12/55=21.82% / 12/55=21.82% / 12/55=21.82% |
| severity=info | 30 | TP28/FP2/ART0 | 2/30=6.67% / 2/30=6.67% / 2/30=6.67% | TP26/FP4/ART0 | 4/30=13.33% / 4/30=13.33% / 4/30=13.33% |
| severity=warning | 220 | TP186/FP3/ART31 | 3/220=1.36% / 3/189=1.59% / 34/220=15.45% | TP175/FP12/ART33 | 12/220=5.45% / 12/187=6.42% / 45/220=20.45% |

Security-category retained findings are still ~half false positives under orig labels (20/41=48.8%; Qwen 13/41=31.7%, B=32.5%), and error-severity retained findings 16/55=29.1% FP (Qwen 12/55=21.8%). The semantic layer's improvement is real but concentrated outside the security/error slices.

## The 21.6% → 6.9% transition and 253/255

- 21.6%→6.9% is caliber A only: 79/365 → 21/305. Numerator: 58 of 79 FP downgraded. Denominator: 365→305 as the 60 downgraded rows (58 FP + 2 TP) leave; 31 ARTIFACT stay in both denominators. Same transition, orig labels: B 23.7%→7.7%, C 30.1%→17.0%. Qwen labels: A 23.6%→9.2%, B 25.9%→10.3%, C 32.6%→20.0%.
- 253/255: 255 = TP among the 365 still-emitted findings (35 of the original 400 sampled findings were no longer emitted — 34 FP + 1 ARTIFACT, 0 TP — so it also equals TP in the original 400); 253 = TP not downgraded (2 link-broken TP lost). Under Qwen labels the same retention is 244/246. Denominator defined in `fp_semantic_filter_eval.py` (`tp_retention=[tp_kept, tp_live]`, paper workspace, not vendored) and recomputed here from the rows.

## Historical rates (72.5 / 26.7 / 22.7 / 23.5)

- **72.5% pre-optimisation** — 174/240=72.50% (caliber A; B=174/231=75.32%, C=183/240=76.25%). recomputed from paper-workspace fp_sample_240.json + fp_adjudication_240.json (not vendored); counts TP57/FP174/ARTIFACT9
- **26.7% after round-1 static optimisation, same 240 sample** — exact (repo,rule,file,line) join of the 240 sample to fp_optimized_rescan25.json detail gives 89 surviving (TP57/FP23/ARTIFACT9), A=23/89=25.84%, B=23/80=28.75%, C=32/89=35.96%. NOT exactly recomputable: fp_optimization_report.md reports 24/90=26.67% (one more surviving FP than the archived rescan detail contains). No archived snapshot reproduces 24/90; treat 26.7% as source-reported, 25.8% as the archived-detail recomputation.
- **22.7% fresh sample new200 after round 2** — join to the archived round-2 scan (fp_semantic_current_scan.json) gives 171 surviving (TP118/FP38/ARTIFACT15), A=38/171=22.22%. NOT exactly recomputable from archived detail: fp_optimization2_report.md reports 39/172=22.67% from an intermediate build; one FP was suppressed between that count and the archived scan (fp_semantic_filter_report.md itself notes 171/194). Treat 22.7% as source-reported.
- **23.5% fresh sample new200b** — 47/200=23.50% (caliber A; B=47/184=25.54%, C=63/200=31.50%). recomputed from paper-workspace fp_adjudication_new200b.json final counts TP137/FP47/ARTIFACT16 (not vendored)

Machine-readable: `fp_three_calibers.json` (includes per-row category/severity/labels, no context text).
