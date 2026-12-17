import argparse
import html
import json
import sys
import traceback
import webbrowser
from pathlib import Path

from classifier import CAUTION, KEEP, SAFE, ClassifiedItem, classify_results
from deleter import DeleteResult, delete_path
from scanner import ScanResult, get_disk_usage, scan_drive

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def fmt_gb(size_bytes: int) -> str:
    gb = size_bytes / (1024**3)
    if gb >= 0.1:
        return f"{gb:6.2f} ГБ"
    mb = size_bytes / (1024**2)
    return f"{mb:6.1f} МБ"


def print_section(title: str, items: list[ClassifiedItem], limit: int = 20) -> None:
    total = sum(x.size_bytes for x in items)
    print(f"\n=== {title} (всего: {fmt_gb(total).strip()}, найдено: {len(items)}) ===")
    if not items:
        print("  (пусто)")
        return
    for item in items[:limit]:
        print(f"  {fmt_gb(item.size_bytes)} | [{item.category}] {item.path}")
        print(f"           Что это: {item.explanation}")
        print(f"           Совет:   {item.action_hint}")


def print_console_report(scan: ScanResult, grouped: dict[str, list[ClassifiedItem]]) -> None:
    print(f"\nДиск {scan.drive}: всего {fmt_gb(scan.total_bytes).strip()}, "
          f"занято {fmt_gb(scan.used_bytes).strip()}, свободно {fmt_gb(scan.free_bytes).strip()}")

    print("\n--- Топ папок в корне диска ---")
    for d in scan.root_dirs[:10]:
        print(f"  {fmt_gb(d.size_bytes)}  {d.path}")

    print("\n--- Топ папок в профиле пользователя ---")
    for d in scan.user_dirs[:10]:
        print(f"  {fmt_gb(d.size_bytes)}  {d.path}")

    print_section("🟢 БЕЗОПАСНО УДАЛИТЬ (SAFE)", grouped[SAFE])
    print_section("🟡 ПРОВЕРИТЬ ВРУЧНУЮ (CAUTION)", grouped[CAUTION])
    print_section("🔴 СИСТЕМНОЕ / НЕ УДАЛЯТЬ (KEEP)", grouped[KEEP], limit=10)
    if scan.skipped_dirs:
        print(f"\n--- Пропущено каталогов при сканировании: {len(scan.skipped_dirs)} ---")
        for sp, reason in scan.skipped_dirs[:10]:
            print(f"  {sp} ({reason})")


def export_json(path: str, scan: ScanResult, grouped: dict[str, list[ClassifiedItem]]) -> None:
    payload = {
        "drive": scan.drive,
        "total_bytes": scan.total_bytes,
        "used_bytes": scan.used_bytes,
        "free_bytes": scan.free_bytes,
        "groups": {
            k: [
                {
                    "path": x.path,
                    "size_bytes": x.size_bytes,
                    "kind": x.kind,
                    "category": x.category,
                    "explanation": x.explanation,
                    "action_hint": x.action_hint,
                    "auto_cleanable": x.auto_cleanable,
                }
                for x in v
            ]
            for k, v in grouped.items()
        },
    }
    Path(path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8", errors="replace")


def export_html(path: str, scan: ScanResult, grouped: dict[str, list[ClassifiedItem]]) -> None:
    badges = {
        SAFE: ("#16a34a", "Безопасно удалить"),
        CAUTION: ("#d97706", "Проверить вручную"),
        KEEP: ("#dc2626", "Не удалять"),
    }
    rows = []
    for level in (SAFE, CAUTION, KEEP):
        color, label = badges[level]
        for item in grouped[level]:
            rows.append(
                f"<tr data-level='{level}'>"
                f"<td><span class='badge' style='background:{color}'>{label}</span></td>"
                f"<td class='num'>{html.escape(fmt_gb(item.size_bytes))}</td>"
                f"<td><b>{html.escape(item.category)}</b><br><code>{html.escape(item.path)}</code></td>"
                f"<td>{html.escape(item.explanation)}<br><small>{html.escape(item.action_hint)}</small></td>"
                f"</tr>"
            )

    safe_gb = fmt_gb(sum(x.size_bytes for x in grouped[SAFE])).strip()
    caution_gb = fmt_gb(sum(x.size_bytes for x in grouped[CAUTION])).strip()

    doc = f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>Анализ диска {html.escape(scan.drive)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }}
  h1 {{ margin-bottom: 6px; }}
  .stats {{ display: flex; gap: 16px; margin: 16px 0; flex-wrap: wrap; }}
  .card {{ background: #1e293b; padding: 12px 18px; border-radius: 10px; }}
  .filters {{ margin: 16px 0; display: flex; gap: 8px; }}
  button {{ background: #334155; color: #fff; border: 0; padding: 8px 14px; border-radius: 8px; cursor: pointer; }}
  button.active {{ background: #2563eb; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #334155; text-align: left; vertical-align: top; }}
  th {{ background: #0b1220; }}
  .num {{ white-space: nowrap; font-variant-numeric: tabular-nums; font-weight: 600; }}
  .badge {{ padding: 3px 8px; border-radius: 6px; font-size: 12px; color: #fff; white-space: nowrap; }}
  code {{ color: #93c5fd; word-break: break-all; }}
  small {{ color: #94a3b8; }}
</style>
</head>
<body>
  <h1>Отчёт анализа диска {html.escape(scan.drive)}</h1>
  <div class="stats">
    <div class="card">Всего: <b>{fmt_gb(scan.total_bytes).strip()}</b></div>
    <div class="card">Занято: <b>{fmt_gb(scan.used_bytes).strip()}</b></div>
    <div class="card">Свободно: <b>{fmt_gb(scan.free_bytes).strip()}</b></div>
    <div class="card">🟢 Можно безопасно очистить: <b>{safe_gb}</b></div>
    <div class="card">🟡 Стоит проверить: <b>{caution_gb}</b></div>
  </div>
  <div class="filters">
    <button class="active" onclick="filterRows('ALL', this)">Все</button>
    <button onclick="filterRows('{SAFE}', this)">🟢 Безопасно удалить</button>
    <button onclick="filterRows('{CAUTION}', this)">🟡 Проверить вручную</button>
    <button onclick="filterRows('{KEEP}', this)">🔴 Системное</button>
  </div>
  <table>
    <thead><tr><th>Статус</th><th>Размер</th><th>Категория и путь</th><th>Пояснение и совет</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
<script>
function filterRows(level, btn) {{
  document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('tbody tr').forEach(tr => {{
    tr.style.display = (level === 'ALL' || tr.dataset.level === level) ? '' : 'none';
  }});
}}
</script>
</body>
</html>"""
    Path(path).write_text(doc, encoding="utf-8", errors="replace")


def _flush_stdin() -> None:
    if sys.platform == "win32":
        import msvcrt
        while msvcrt.kbhit():
            msvcrt.getch()


def _format_delete_result(res: DeleteResult) -> str:
    if res.status == "recycled":
        return "Отправлено в Корзину."
    if res.status == "deleted":
        return f"Удалено безвозвратно (объектов: {res.deleted_count})."
    if res.status == "partial":
        return f"Частично очищено: удалено {res.deleted_count}, пропущено {res.skipped_count} ({res.error})."
    return f"Не выполнено [{res.status}]: {res.error}"


def run_safe_cleanup(items: list[ClassifiedItem], permanent: bool = False) -> None:
    cleanable = [x for x in items if x.auto_cleanable]
    if not cleanable:
        print("\nНет элементов для автоматической безопасной очистки.")
        return
    mode_txt = "БЕЗВОЗВРАТНО" if permanent else "в Корзину"
    print(f"\n--- Безопасная очистка ({mode_txt}, требуется подтверждение для каждого пункта) ---")
    for item in cleanable:
        _flush_stdin()
        kind_note = " [КАТАЛОГ с содержимым]" if item.kind == "dir" else ""
        ans = input(f"Удалить{kind_note} {item.path} ({fmt_gb(item.size_bytes).strip()})? [y/N]: ").strip().lower()
        if ans == "y":
            res = delete_path(
                item.path,
                item.safety,
                permanent=permanent,
                allow_dir_delete=(item.kind == "dir"),
                expected_kind=item.kind,
                expected_file_id=item.file_id,
                require_file_id=True,
            )
            print(" ", _format_delete_result(res))


def run_interactive_menu(
    scan: ScanResult,
    grouped: dict[str, list[ClassifiedItem]],
    html_path: str | None,
    permanent: bool = False,
) -> None:
    safe_items = grouped[SAFE]
    caution_items = grouped[CAUTION]
    indexed: list[ClassifiedItem] = []
    mode_txt = "БЕЗВОЗВРАТНО (--permanent)" if permanent else "в Корзину (по умолчанию)"

    print(f"\n================ МЕНЮ ОЧИСТКИ [{mode_txt}] ================")
    if safe_items:
        print("🟢 Безопасно удалить (SAFE):")
        for item in safe_items:
            indexed.append(item)
            print(f"  [{len(indexed):2d}] {fmt_gb(item.size_bytes)} | {item.category} — {item.path}")

    if caution_items:
        print("\n🟡 Проверить перед удалением (CAUTION, топ-15):")
        for item in caution_items[:15]:
            indexed.append(item)
            print(f"  [{len(indexed):2d}] {fmt_gb(item.size_bytes)} | {item.category} — {item.path}")

    while True:
        print("\nДействия:")
        print(f"  [A] Очистить всё из 🟢 SAFE ({mode_txt})")
        print("  [номера через запятую, напр. 1,3,5] Удалить выбранные пункты")
        if html_path:
            print("  [H] Открыть HTML-отчёт в браузере")
        print("  [0] Выход")
        _flush_stdin()
        try:
            choice = input("Ваш выбор: ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if choice in {"0", ""}:
            break
        if choice.lower() == "h" and html_path:
            webbrowser.open(Path(html_path).resolve().as_uri())
            continue
        if choice.lower() == "a":
            if not safe_items:
                print("Список 🟢 SAFE пуст.")
                continue
            total_safe = sum(x.size_bytes for x in safe_items)
            confirm = input(f"Подтвердите очистку всех пунктов SAFE ({fmt_gb(total_safe).strip()}) [y/N]: ").strip().lower()
            if confirm == "y":
                for item in safe_items:
                    res = delete_path(
                        item.path,
                        item.safety,
                        permanent=permanent,
                        allow_dir_delete=(item.kind == "dir"),
                        expected_kind=item.kind,
                        expected_file_id=item.file_id,
                        require_file_id=True,
                    )
                    print(f"  {item.path}: {_format_delete_result(res)}")
                _, _, new_free = get_disk_usage(scan.drive)
                print(f"\nСвободно на {scan.drive}: {fmt_gb(new_free).strip()} (было {fmt_gb(scan.free_bytes).strip()})")
            continue

        selected: list[ClassifiedItem] = []
        valid = True
        for part in choice.split(","):
            part = part.strip()
            if not part.isdigit():
                valid = False
                break
            idx = int(part)
            if idx < 1 or idx > len(indexed):
                valid = False
                break
            selected.append(indexed[idx - 1])

        if not valid or not selected:
            print("Неверный ввод. Введите A, H, 0 или номера через запятую.")
            continue

        total_sel = sum(x.size_bytes for x in selected)
        print("Выбрано:")
        for item in selected:
            tag = " [КАТАЛОГ]" if item.kind == "dir" else ""
            print(f"  - {item.path}{tag} ({fmt_gb(item.size_bytes).strip()})")
        confirm = input(f"Удалить выбранное ({fmt_gb(total_sel).strip()}, {mode_txt})? [y/N]: ").strip().lower()
        if confirm == "y":
            for item in selected:
                res = delete_path(
                    item.path,
                    item.safety,
                    permanent=permanent,
                    allow_dir_delete=(item.kind == "dir"),
                    expected_kind=item.kind,
                    expected_file_id=item.file_id,
                    require_file_id=True,
                )
                print(f"  {item.path}: {_format_delete_result(res)}")
            _, _, new_free = get_disk_usage(scan.drive)
            print(f"\nСвободно на {scan.drive}: {fmt_gb(new_free).strip()} (было {fmt_gb(scan.free_bytes).strip()})")


def main() -> None:
    parser = argparse.ArgumentParser(description="Агент анализа больших файлов и папок Windows")
    parser.add_argument("--drive", default="C:\\", help="Диск для сканирования (по умолчанию C:\\)")
    parser.add_argument("--min-file-mb", type=int, default=500, help="Минимальный размер файла в МБ (по умолчанию 500)")
    parser.add_argument("--min-dir-mb", type=int, default=500, help="Минимальный размер папки в МБ (по умолчанию 500)")
    parser.add_argument("--skip-windows", action="store_true", help="Пропустить сканирование C:\\Windows для ускорения")
    parser.add_argument("--html", help="Сохранить интерактивный HTML-отчёт")
    parser.add_argument("--open-html", action="store_true", help="Открыть HTML-отчёт в браузере")
    parser.add_argument("--json", help="Сохранить отчёт в JSON")
    parser.add_argument("--clean-safe", action="store_true", help="Интерактивно очистить безопасные категории")
    parser.add_argument("--permanent", action="store_true", help="Удалять безвозвратно вместо отправки в Корзину")
    parser.add_argument("--interactive", action="store_true", help="Открыть интерактивное меню очистки после сканирования")
    parser.add_argument("--wait", action="store_true", help="Ждать нажатия Enter перед выходом")
    args = parser.parse_args()

    print(f"Сканирую {args.drive} (файлы >= {args.min_file_mb} МБ)...")
    scan = scan_drive(
        drive=args.drive,
        min_file_mb=args.min_file_mb,
        min_dir_mb=args.min_dir_mb,
        skip_windows=args.skip_windows,
    )
    grouped = classify_results(scan)
    print_console_report(scan, grouped)

    if args.html:
        export_html(args.html, scan, grouped)
        print(f"\nHTML-отчёт сохранён: {args.html}")
        if args.open_html:
            webbrowser.open(Path(args.html).resolve().as_uri())
    if args.json:
        export_json(args.json, scan, grouped)
        print(f"JSON-отчёт сохранён: {args.json}")
    if args.clean_safe:
        run_safe_cleanup(grouped[SAFE], permanent=args.permanent)
    if args.interactive:
        run_interactive_menu(scan, grouped, args.html, permanent=args.permanent)
    elif args.wait:
        _flush_stdin()
        input("\nГотово! Нажмите Enter для выхода...")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
