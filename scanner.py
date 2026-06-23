import argparse
import json
import re
from pathlib import Path

PATTERNS = {
    'email': re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'),
    'phone': re.compile(r'(?:\+7|8)[\s\-\(]*\d{3}[\s\-\)]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2}'),
    'passport_like': re.compile(r'\b\d{4}\s?\d{6}\b'),
    'snils_like': re.compile(r'\b\d{3}[-\s]?\d{3}[-\s]?\d{3}\s?\d{2}\b'),
}

MASKS = {
    'email': '[EMAIL_MASKED]',
    'phone': '[PHONE_MASKED]',
    'passport_like': '[PASSPORT_MASKED]',
    'snils_like': '[SNILS_MASKED]',
}


def scan_text(text: str):
    results = {}
    for name, pattern in PATTERNS.items():
        matches = pattern.findall(text)
        results[name] = {
            'count': len(matches),
            'examples': matches[:3],
        }
    return results


def redact_text(text: str):
    redacted = text
    for name, pattern in PATTERNS.items():
        redacted = pattern.sub(MASKS[name], redacted)
    return redacted


def main():
    parser = argparse.ArgumentParser(description='Поиск и маскирование чувствительных данных в текстовом файле')
    parser.add_argument('--input', required=True, help='Путь к исходному txt/csv-файлу')
    parser.add_argument('--output', default='output/redacted_text.txt', help='Путь для сохранения очищенного файла')
    parser.add_argument('--report', default='output/scan_report.json', help='Путь для сохранения JSON-отчета')
    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)
    report_path = Path(args.report)

    if not input_path.exists():
        raise FileNotFoundError(f'Файл не найден: {input_path}')

    text = input_path.read_text(encoding='utf-8')
    results = scan_text(text)
    redacted = redact_text(text)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    output_path.write_text(redacted, encoding='utf-8')
    report_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding='utf-8')

    print('Проверка файла завершена')
    print(f'Исходный файл: {input_path}')
    print(f'Очищенный файл: {output_path}')
    print(f'JSON-отчет: {report_path}')
    print('\nНайденные типы данных:')
    for name, info in results.items():
        print(f'- {name}: {info["count"]}')


if __name__ == '__main__':
    main()
