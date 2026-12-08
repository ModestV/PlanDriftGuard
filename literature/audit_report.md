# Аудит библиографии (100 записей) — IPI-защиты для LLM-агентов

Дата проверки: 2026-12-09. Исходный файл `source_list_100_raw.md` не изменялся.

## Итоги по статусам

| Статус | Кол-во | Смысл |
|---|---|---|
| verified | 29 | метаданные совпадают с первоисточником (добавлены только DOI/URL и уточнено название venue) |
| corrected | 64 | работа существует, исправлены поля (авторы, год, venue, название) |
| mismatch | 7 | URL/arXiv ID в списке указывает на другую работу; найдена и проверена задуманная работа |
| not_found | 0 | — |

Существование всех 100 работ подтверждено. В `references_verified.bib` 93 записи (verified + corrected). 7 записей со статусом mismatch вынесены в отдельный файл `references_mismatch_resolved.bib`: там метаданные задуманной работы, тоже проверенные. Перед импортом в Zotero их стоит просмотреть.

Источники проверки: arXiv API (пакетный `id_list`), ACL Anthology (`.bib`), Crossref API (DOI), PMLR (страницы и индексы томов v119/v235/v267/v306), proceedings.neurips.cc (индексы 2017–2024), proceedings.iclr.cc (2024–2025), OpenReview API, Semantic Scholar batch API, страницы NDSS, USENIX, ВШЭ, журнала JISP. DBLP API был недоступен: возвращал bot-challenge (HTTP 202). Поэтому venue и год проверялись по перечисленным выше источникам, а записи DBLP учитывались только через их зеркала в OpenReview и Semantic Scholar.

## Записи mismatch: что было и что найдено

| № | В списке | Что на самом деле по ID/URL | Задуманная работа (проверена) |
|---|---|---|---|
| 38 | DeepInception, arXiv 2311.03144 | «Cross-Plane Thermal Transport in Layered Materials» | arXiv 2311.03191, Xuan Li и др., 2023 (arXiv preprint) |
| 39 | Many-shot Jailbreaking, arXiv 2404.13002 | статья о классификации металлолома | Anil и др., NeurIPS 2024, DOI 10.52202/079017-4121 (версии на arXiv нет) |
| 40 | ArtPrompt, ACL Anthology 2024.findings-acl.136 | «Multilingual Instruction Tuning With Just a Pinch of Multilinguality» | ACL 2024 (long) 2024.acl-long.809, arXiv 2402.11753, Jiang и др. |
| 42 | Self-Reminder, arXiv 2302.04131 | статья о скирмионах (физика) | Xie и др., Nature Machine Intelligence 5(12), 2023, DOI 10.1038/s42256-023-00765-8 |
| 44 | SecAlign, arXiv 2406.08915 | GluPredKit (прогноз глюкозы) | «SecAlign: Defending Against Prompt Injection with Preference Optimization», arXiv 2410.05451, ACM CCS 2025. Название из списка не существует |
| 57 | ToolEmu, arXiv 2309.15805 | статья по интегро-дифференциальным уравнениям | «Identifying the Risks of LM Agents with an LM-Emulated Sandbox», arXiv 2309.15817, ICLR 2024 (не EMNLP 2023) |
| 99 | PromptBench, arXiv 2310.08955 | статья о WSe2 (физика) | PromptRobust (бывш. PromptBench), arXiv 2306.04528, LAMPS@CCS 2024, DOI 10.1145/3689217.3690621 |

Во всех этих записях, кроме 40 и 57, были указаны и чужие авторы: например, в 38 и 42 стояли авторы AutoDAN, в 39 — авторы HarmBench.

## Самые важные исправления

- **5 InjecAgent**: авторы полностью заменены на Qiusi Zhan, Zhixiang Liang, Zifan Ying, Daniel Kang. Venue: Findings of ACL 2024, DOI 10.18653/v1/2024.findings-acl.624.
- **6 BIPIA**: официальное название без префикса «BIPIA:». Первая версия на arXiv — 21.12.2023. Работа опубликована на KDD 2025, DOI 10.1145/3690624.3709179.
- **1 Greshake и др.**: исправлен автор (Sahar Abdelnabi вместо «Sven»). Venue — AISec@CCS 2023, DOI 10.1145/3605764.3623985.
- **2**: исправлен автор (Fábio Perez вместо «Faisal»).
- **12 TopicAttack**: добавлен пропущенный соавтор Haoran Li.
- **21 Tool selection**: работа опубликована на NDSS 2026 (DOI 10.14722/ndss.2026.230675).
- **33 TAP**: правильное название — «Tree of Attacks: Jailbreaking Black-Box LLMs Automatically». Авторы были от PAIR, правильно — Mehrotra и др. Venue: NeurIPS 2024.
- **34 PAIR**: опубликована на IEEE SaTML 2025.
- **35 MasterKey**: исправлен список авторов (9 человек).
- **36 GPTFuzzer**: заявленная публикация на IEEE S&P 2024 не подтверждена → arXiv preprint. Авторы исправлены.
- **41 SmoothLLM**: на ICLR 2024 статья была отклонена. Принята в TMLR (2025).
- **43 StruQ**: авторы — Chen, Piet, Sitawarin, Wagner, а не «Fangzhao Wu et al.». Venue: USENIX Security 2025.
- **70 SeeAct**: официальное название — «GPT-4V(ision) is a Generalist Web Agent, if Grounded», ICML 2024.
- **71 OS-Copilot**: публикация на ACL не подтверждена → arXiv preprint.
- **83 BGE-M3**: официальное название — «M3-Embedding: …», Findings of ACL 2024.
- **93 Do-Not-Answer**: опубликована в Findings of EACL 2024, а не на ACL. Опубликованное название — «Do-Not-Answer: Evaluating Safeguards in LLMs».
- **96 StrongREJECT**: официальное название — «A StrongREJECT for Empty Jailbreaks», авторы Souly и др., NeurIPS 2024 D&B.
- **98 TrustLLM**: ICML 2024, название с префиксом «Position:», 71 автор.
- В большинстве записей из блока Adjacent стояло «et al.» или вымышленный первый автор. Это затронуло записи 48, 49, 56, 58, 59, 64, 66–69, 73, 75, 77, 90, 91, 94, 97. Везде восстановлен полный список авторов. Где существует рецензируемая версия, исправлены год и venue: 50, 51, 58, 73, 77, 90 и др.

### Оговорки, оставленные в примечаниях (note)

- **39**: в материалах NeurIPS и в Crossref имена напечатаны как «Fracesco Mosconi» и «Tamera Lanhan». Оставлены как в источнике; вероятно, это опечатки (Francesco Mosconi, Tamera Lanham).
- **99**: в Crossref дата выпуска указана как 2023. Сам семинар LAMPS'24 проходил в рамках CCS 2024, поэтому указан 2024 год.
- **30**: DOI 10.48612/jisp/mbvv-n1u7-z7be взят со страницы журнала и разрешается через doi.org, но в Crossref не индексирован.
- **53 ReAct**: venue ICLR 2023 подтверждён комментарием на arXiv и данными Semantic Scholar. Страница ICLR 2023 на proceedings.iclr.cc недоступна.
- **29**: номер тома в источниках не указан, поэтому поле volume оставлено пустым.
- **22**: arXiv ID в исходной записи отсутствовал и не добавлялся.
- Для статей NeurIPS 2017 и 2020 (записи 78, 87, 88), для ICLR, ICML (PMLR), TMLR и USENIX DOI не указаны: у этих изданий DOI нет или они не найдены.

## Замены

Записей со статусом not_found нет, поэтому список уже насчитывает 100 работ. Если вы решите не включать записи mismatch (38, 39, 40, 42, 44, 57, 99) или заменить часть записей Adjacent работами ближе к теме IPI, ниже есть резерв. Все работы этого резерва реально существуют: метаданные проверены через arXiv API. Venue указаны только там, где их подтверждает комментарий на arXiv; в остальных случаях перед цитированием venue нужно проверить.

1. Debenedetti E., Shumailov I., Fan T., Hayes J. и др. **Defeating Prompt Injections by Design** (CaMeL). arXiv:2503.18813, 2025.
2. Hines K., Lopez G., Hall M., Zarfati F. и др. **Defending Against Indirect Prompt Injection Attacks With Spotlighting**. arXiv:2403.14720, 2024.
3. Liu Y., Jia Y., Jia J., Song D., Gong N. Z. **DataSentinel: A Game-Theoretic Detection of Prompt Injection Attacks**. arXiv:2504.11358, 2025. Согласно комментарию на arXiv — IEEE S&P 2025, Distinguished Paper.
4. Chen S., Zharmagambetov A., Wagner D., Guo C. **Meta-SecAlign: Training LLMs against Prompt Injection for Robust Agents**. arXiv:2507.02735, 2025.
5. Shi T., Zhu K., Wang Z., Jia Y. и др. **PromptArmor: Simple yet Effective Prompt Injection Defenses**. arXiv:2507.15219, 2025.
6. Evtimov I., Zharmagambetov A., Grattafiori A., Guo C. и др. **WASP: Benchmarking Web Agent Security Against Prompt Injection Attacks**. arXiv:2504.18575, 2025.
7. Shi T., He J., Wang Z., Li H. и др. **Progent: Securing AI Agents with Privilege Control**. arXiv:2504.11703, 2025.
8. Costa M., Köpf B., Kolluri A., Paverd A. и др. **Securing AI Agents with Information-Flow Control** (FIDES). arXiv:2505.23643, 2025.

## Файлы

- `sources_audited.csv` — все 100 записей с колонками id, status, title, authors, year, venue, doi, arxiv, url, relevance, note.
- `references_verified.bib` — 93 записи BibTeX (verified + corrected). Ключи вида `greshake2023not`. В поле `keywords` указаны relevance и статус аудита.
- `references_mismatch_resolved.bib` — 7 записей mismatch с проверенными метаданными задуманных работ.
