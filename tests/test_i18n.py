import ast
import unittest
from pathlib import Path
from string import Formatter

from otf.i18n import language, set_language, tr


def _fields(template):
    fields = set()
    for _, field, spec, _ in Formatter().parse(template):
        if field is not None:
            fields.add(field)
            fields.update(_fields(spec))
    return fields


class TranslationTests(unittest.TestCase):
    def test_formats_the_selected_template_only(self):
        self.addCleanup(set_language, language())
        for lang, expected in (("de", "Datei {name}: 7"), ("en", "7: file {name}")):
            with self.subTest(lang=lang):
                set_language(lang)
                self.assertEqual(language(), lang)
                self.assertEqual(
                    tr("Datei {name}: {count}", "{count}: file {name}", name="{name}", count=7),
                    expected,
                )

    def test_invalid_selection_preserves_the_active_language(self):
        before = language()
        with self.assertRaises(ValueError):
            set_language("invalid")
        self.assertEqual(language(), before)

    def test_all_translation_calls_use_static_templates_with_matching_placeholders(self):
        package = Path(__file__).resolve().parents[1] / "otf"
        count = 0
        for path in sorted(package.rglob("*.py")):
            source = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(source):
                if not (
                    isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "tr"
                ):
                    continue
                # Plain labels can come from static tables; only calls with values format a template.
                literal_pair = len(node.args) == 2 and all(isinstance(arg, ast.Constant) for arg in node.args)
                if not node.keywords and not literal_pair:
                    continue
                with self.subTest(file=path.name, line=node.lineno):
                    count += 1
                    self.assertGreaterEqual(len(node.args), 2)
                    de, en = node.args[:2]
                    self.assertIsInstance(de, ast.Constant)
                    self.assertIsInstance(en, ast.Constant)
                    self.assertIsInstance(de.value, str)
                    self.assertIsInstance(en.value, str)
                    self.assertEqual(_fields(de.value), _fields(en.value))
                    if not node.keywords:
                        self.assertFalse(_fields(de.value))
        self.assertGreater(count, 0)


if __name__ == "__main__":
    unittest.main()
