# PlanDriftGuard
Проверка вызовов инструментов LLM-агентов с учётом происхождения аргументов: ретроспективная оценка на опубликованных трассах AgentDojo. Для работы не нужны API, ключи и GPU.

- [agentdojo_study/](agentdojo_study/) — код, протокол с хешами и поправками, результаты (`results/` — протокол v2, `results_v1/` — первая версия), лист независимой разметки. Инструкция по воспроизведению: [agentdojo_study/README.md](agentdojo_study/README.md).
- [tests/](tests/) — модульные тесты (`python -m unittest discover -s tests`).
- [paper/](paper/) — исходный текст рукописи (рус./англ.), список литературы, сборка DOCX по шаблону журнала (`paper/build_docx.py`, шаблон журнала в репозиторий не входит).
- [submission/](submission/) — собранная рукопись.
- [literature/](literature/) — аудит списка источников.
- `PlanDriftGuard_results.zip` — синтетический пилот (предварительная версия).

Ключ к листу разметки (`annotation_key_DO_NOT_SHOW.csv`) в репозиторий намеренно не включён, чтобы разметчики работали вслепую. Он создаётся заново командой `python -m agentdojo_study.annotation sample`.
