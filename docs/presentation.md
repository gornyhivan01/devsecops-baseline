# Презентация и доклад

| Материал | Файл |
|---|---|
| Слайды (Markdown) | [defense-slides.md](defense-slides.md) |
| Слайды (HTML) | [defense-slides.html](defense-slides.html) |
| Слайды (PDF) | [defense-slides.pdf](defense-slides.pdf) |
| Слайды (PPTX) | [defense-slides.pptx](defense-slides.pptx) |
| Текст доклада (Markdown) | [defense-speech.md](defense-speech.md) |
| Текст доклада (DOCX) | [defense-speech.docx](defense-speech.docx) |
| Сценарии демо | [defense-scenarios.md](defense-scenarios.md) |
| Краткий тайминг | [demo-script.md](demo-script.md) |

## Формат слайдов

`defense-slides.md` — Markdown-презентация для Marp:

```bash
npx @marp-team/marp-cli docs/defense-slides.md --pdf
# или
npx @marp-team/marp-cli docs/defense-slides.md --pptx
```

Если Marp не установлен, файл можно открыть в VS Code с расширением Marp for
VS Code или использовать как обычный Markdown.

## Тайминг

| Блок | Время |
|---|---|
| Введение и проблема | 1,5 мин |
| Что сделано и архитектура | 2 мин |
| Безопасность приложения и данные | 2,5 мин |
| CI и security pipeline | 2 мин |
| Waiver | 2 мин |
| Демо | 4 мин |
| Supply chain и reusable workflow | 2 мин |
| Доказательства и ограничения | 2 мин |
| Handover и вопросы | 2 мин |

## Что показать вживую

- `/health/ready`, `/docs` (локально), `/metrics`.
- PR с зелёными checks и `scan`.
- Artifacts `security-reports-*` и `security-report.html`.
- `audit_log` после логина/отказа RBAC.
- `security/check_pinning.py` и отрицательный пример с тегом.

## Вопросы, к которым быть готовым

- Почему Argon2id для паролей, а SHA-256 для refresh?
- Почему 404 вместо 403?
- Почему waiver — не отключение сканера?
- Почему `approvals=0` сейчас и что будет в production?
- Почему репозиторий public до сдачи?
- Что останется после handover и кто owner рисков?
